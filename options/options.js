/* global Dkim, browser */
"use strict";

const element = id => document.getElementById(id);

async function loadKeys() {
  return (await browser.storage.local.get("keys")).keys ?? [];
}

function createElement(tagName, textContent) {
  const newElement = document.createElement(tagName);
  newElement.textContent = textContent;
  return newElement;
}

async function render() {
  const keys = await loadKeys();
  const entries = [];
  for (const key of keys) {
    const entry = document.createElement("div");
    entry.className = "key";
    const removeButton = createElement("button", "Remove");
    removeButton.addEventListener("click", async () => {
      if (confirm(`Remove key ${key.selector} for ${key.domain}?`)) {
        const remaining = (await loadKeys()).filter(
          other => other.domain != key.domain || other.selector != key.selector
        );
        await browser.storage.local.set({ keys: remaining });
        await render();
      }
    });
    entry.append(
      createElement("h3", key.domain),
      createElement("div", `TXT record ${key.selector}._domainkey.${key.domain}`),
      createElement("code", await Dkim.createDnsRecord(key.privateKey)),
      removeButton
    );
    entries.push(entry);
  }
  element("keys").replaceChildren(...entries);
  element("empty").hidden = keys.length > 0;
}

element("generate").addEventListener("click", async () => {
  element("privateKey").value = await Dkim.generateRsaKeyPem();
});

element("form").addEventListener("submit", async event => {
  event.preventDefault();
  element("error").textContent = "";
  try {
    const domain = element("domain").value.trim().toLowerCase();
    const selector = element("selector").value.trim().toLowerCase();
    const privateKey = element("privateKey").value.trim();
    const dnsName = /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/;
    if (!dnsName.test(domain) || !dnsName.test(selector)) {
      throw new Error("Invalid domain or selector (enter internationalized domains as xn--...)");
    }
    // Validates the key as well
    await Dkim.createDnsRecord(privateKey);
    const keys = await loadKeys();
    if (keys.some(key => key.domain == domain && key.selector == selector)) {
      throw new Error("There is already a key for this domain and selector");
    }
    await browser.storage.local.set({ keys: [...keys, { domain, selector, privateKey }] });
    event.target.reset();
    await render();
  } catch (error) {
    element("error").textContent = error.message || "The key could not be read";
  }
});

async function showSupportWarning() {
  const supportError = await browser.runtime.sendMessage("getSupportError");
  if (supportError !== null) {
    element("warningDetails").textContent = `Details: ${supportError}`;
    element("warning").hidden = false;
  }
}

render();
showSupportWarning();
