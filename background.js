/* global Dkim, browser */
"use strict";

/** Returns null if signing is possible in this Thunderbird version, otherwise an error message */
async function getSupportError() {
  try {
    return await browser.dkimSend.checkSupport();
  } catch (error) {
    return error.message;
  }
}

async function signMessage(message) {
  const { keys = [] } = await browser.storage.local.get("keys");
  const signatureHeaders = await Dkim.sign(message, keys);
  console.info(signatureHeaders ?? "DKIM Signer: no key for this sender domain, sending unsigned");
  return signatureHeaders;
}

async function start() {
  if ((await getSupportError()) === null) {
    browser.dkimSend.onBeforeDelivery.addListener(signMessage);
    return;
  }
  // Emails would be sent unsigned unnoticed, so show the settings page with its warning
  const { keys = [] } = await browser.storage.local.get("keys");
  if (keys.length) {
    await browser.runtime.openOptionsPage();
  }
}

// Used by the settings page
browser.runtime.onMessage.addListener(message => (message == "getSupportError" ? getSupportError() : undefined));

start();
