/* global ExtensionCommon, ChromeUtils, IOUtils, Services, Cc, Ci, Cr */
"use strict";

var { MailServices } = ChromeUtils.importESModule("resource:///modules/MailServices.sys.mjs");
var { MessageSend } = ChromeUtils.importESModule("resource:///modules/MessageSend.sys.mjs");

/**
 * Replaces the delivery file of a MessageSend instance by a signed copy.
 * At this point the file is final: Bcc is stripped, Date, Message-ID, MIME structure
 * and S/MIME or OpenPGP parts are present. The SMTP client only applies dot-stuffing.
 */
async function signDeliveryFile(msgSend, requestSignature) {
  const server = MailServices.outgoingServer.getServerByIdentity(msgSend._userIdentity);
  if (server?.type != "smtp") {
    // Exchange (EWS/Graph) servers rebuild the message themselves
    return;
  }

  const unsignedFile = msgSend._deliveryFile;
  const message = await IOUtils.read(unsignedFile.path);
  const signatureHeaders = await requestSignature(message.buffer);
  if (signatureHeaders === null || signatureHeaders === undefined) {
    return;
  }
  if (!/^DKIM-Signature:[\x20-\x7e\t\r\n]*\r\n$/.test(signatureHeaders) || signatureHeaders.includes("\r\n\r\n")) {
    throw new Error("Invalid DKIM-Signature header");
  }
  if (msgSend._deliveryFile != unsignedFile) {
    throw new Error("Sending was cancelled");
  }

  const headerBytes = Uint8Array.from(signatureHeaders, character => character.charCodeAt(0));
  const signedMessage = new Uint8Array(headerBytes.length + message.length);
  signedMessage.set(headerBytes);
  signedMessage.set(message, headerBytes.length);

  const tempFile = Services.dirsvc.get("TmpD", Ci.nsIFile);
  tempFile.append("nsemail-dkim.tmp");
  tempFile.createUnique(Ci.nsIFile.NORMAL_FILE_TYPE, 0o600);
  await IOUtils.write(tempFile.path, signedMessage);

  // Use a fresh nsIFile, because nsIFile may cache the size of the empty file
  const signedFile = Cc["@mozilla.org/file/local;1"].createInstance(Ci.nsIFile);
  signedFile.initWithPath(tempFile.path);

  // Thunderbird removes _deliveryFile itself after sending, if it differs from _messageFile
  msgSend._deliveryFile = signedFile;
  if (unsignedFile != msgSend._messageFile) {
    await IOUtils.remove(unsignedFile.path);
  }
}

this.dkimSend = class extends ExtensionCommon.ExtensionAPI {
  getAPI(context) {
    return {
      dkimSend: {
        onBeforeDelivery: new ExtensionCommon.EventManager({
          context,
          name: "dkimSend.onBeforeDelivery",
          register: fire => {
            const originalDeliverAsMail = MessageSend.prototype._deliverAsMail;
            if (typeof originalDeliverAsMail != "function") {
              throw new Error("MessageSend._deliverAsMail not found, Thunderbird version is not supported");
            }

            const signingDeliverAsMail = async function (...args) {
              try {
                await signDeliveryFile(this, message => fire.async(message));
              } catch (error) {
                // Never send unsigned by accident. Same error handling as in createAndSendMessage
                console.error("DKIM Signer:", error);
                this.fail(Cr.NS_ERROR_FAILURE, `DKIM-Signatur fehlgeschlagen, die Nachricht wurde nicht gesendet: ${error.message}`);
                this.notifyListenerOnStopSending(null, Cr.NS_ERROR_FAILURE, null, null);
                throw error;
              }
              return originalDeliverAsMail.apply(this, args);
            };
            MessageSend.prototype._deliverAsMail = signingDeliverAsMail;

            return () => {
              if (MessageSend.prototype._deliverAsMail == signingDeliverAsMail) {
                MessageSend.prototype._deliverAsMail = originalDeliverAsMail;
              }
            };
          },
        }).api(),
      },
    };
  }
};
