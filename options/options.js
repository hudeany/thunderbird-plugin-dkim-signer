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
    const removeButton = createElement("button", "Entfernen");
    removeButton.addEventListener("click", async () => {
      if (confirm(`Schlüssel ${key.selector} für ${key.domain} entfernen?`)) {
        const remaining = (await loadKeys()).filter(
          other => other.domain != key.domain || other.selector != key.selector
        );
        await browser.storage.local.set({ keys: remaining });
        await render();
      }
    });
    entry.append(
      createElement("h3", key.domain),
      createElement("div", `TXT-Record ${key.selector}._domainkey.${key.domain}`),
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
      throw new Error("Domain oder Selector ist ungültig (Umlautdomains als xn--... angeben)");
    }
    // Validates the key as well
    await Dkim.createDnsRecord(privateKey);
    const keys = await loadKeys();
    if (keys.some(key => key.domain == domain && key.selector == selector)) {
      throw new Error("Für diese Domain und diesen Selector gibt es bereits einen Schlüssel");
    }
    await browser.storage.local.set({ keys: [...keys, { domain, selector, privateKey }] });
    event.target.reset();
    await render();
  } catch (error) {
    element("error").textContent = error.message || "Der Schlüssel konnte nicht gelesen werden";
  }
});

render();
