/* global Dkim, browser */
"use strict";

browser.dkimSend.onBeforeDelivery.addListener(async message => {
  const { keys = [] } = await browser.storage.local.get("keys");
  const signatureHeaders = await Dkim.sign(message, keys);
  console.info(signatureHeaders ?? "DKIM Signer: no key for this sender domain, sending unsigned");
  return signatureHeaders;
});
