"use strict";

/**
 * DKIM signing (RFC 6376, RFC 8463) with relaxed/relaxed canonicalization.
 * Header text is handled as binary string (one character per byte), therefore only
 * space and tab may be treated as whitespace: \s and trim() would also match 0xA0.
 */
const Dkim = (() => {
  const SIGNED_HEADERS = [
    "From", "To", "Cc", "Reply-To", "Subject", "Date", "Message-ID", "In-Reply-To", "References",
    "MIME-Version", "Content-Type", "Content-Transfer-Encoding",
  ];

  const OID_RSA = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
  const OID_ED25519 = [0x06, 0x03, 0x2b, 0x65, 0x70];

  function bytesToBinaryString(bytes) {
    let result = "";
    for (let i = 0; i < bytes.length; i += 8192) {
      result += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
    }
    return result;
  }

  function binaryStringToBytes(text) {
    return Uint8Array.from(text, character => character.charCodeAt(0));
  }

  function toBase64(buffer) {
    return btoa(bytesToBinaryString(new Uint8Array(buffer)));
  }

  /** Returns the index of the first body byte, or the message length if there is no body */
  function findBodyStart(message) {
    for (let i = 0; i + 3 < message.length; i++) {
      if (message[i] == 13 && message[i + 1] == 10 && message[i + 2] == 13 && message[i + 3] == 10) {
        return i + 4;
      }
    }
    return message.length;
  }

  function parseHeaders(headerText) {
    const headers = [];
    for (const line of headerText.split("\r\n")) {
      if (/^[ \t]/.test(line) && headers.length) {
        headers[headers.length - 1].value += "\r\n" + line;
      } else if (line.includes(":")) {
        const colon = line.indexOf(":");
        headers.push({ name: line.slice(0, colon), value: line.slice(colon + 1) });
      }
    }
    return headers;
  }

  /** Canonicalized header without trailing CRLF */
  function canonicalizeHeader(name, value) {
    const canonicalName = name.replace(/[ \t]+$/, "").toLowerCase();
    const canonicalValue = value.replace(/\r\n/g, "").replace(/[ \t]+/g, " ").replace(/^ | $/g, "");
    return `${canonicalName}:${canonicalValue}`;
  }

  /** Works on bytes in a single pass, so large attachments stay cheap */
  function canonicalizeBody(body) {
    const result = new Uint8Array(body.length + 2);
    let length = 0;
    let pendingLineBreaks = 0;
    let pendingWhitespace = false;
    for (let i = 0; i < body.length; i++) {
      const byte = body[i];
      if (byte == 13 && body[i + 1] == 10) {
        pendingLineBreaks++;
        pendingWhitespace = false;
        i++;
      } else if (byte == 32 || byte == 9) {
        pendingWhitespace = true;
      } else {
        for (; pendingLineBreaks > 0; pendingLineBreaks--) {
          // Cannot overflow: every pending line break was read from the input
          result[length++] = 13;
          result[length++] = 10;
        }
        if (pendingWhitespace) {
          result[length++] = 32;
          pendingWhitespace = false;
        }
        result[length++] = byte;
      }
    }
    if (length > 0) {
      result[length++] = 13;
      result[length++] = 10;
    }
    return result.subarray(0, length);
  }

  /** Domain of the first From address, or null */
  function getFromDomain(headers) {
    const from = headers.find(header => header.name.trim().toLowerCase() == "from");
    if (!from) {
      return null;
    }
    const value = from.value
      .replace(/\r\n/g, "")
      .replace(/"(?:[^"\\]|\\.)*"/g, "")
      .replace(/\([^()]*\)/g, "");
    const address = value.match(/<([^<>]*)>/)?.[1] ?? value.split(",")[0];
    const domain = address.slice(address.lastIndexOf("@") + 1).trim().toLowerCase();
    return address.includes("@") && domain ? domain : null;
  }

  function indexOfBytes(data, pattern) {
    for (let i = 0; i + pattern.length <= data.length; i++) {
      if (pattern.every((byte, offset) => data[i + offset] == byte)) {
        return i;
      }
    }
    return -1;
  }

  function derElement(tag, content) {
    const size = content.length;
    let lengthBytes;
    if (size < 0x80) {
      lengthBytes = [size];
    } else if (size < 0x100) {
      lengthBytes = [0x81, size];
    } else {
      lengthBytes = [0x82, size >> 8, size & 0xff];
    }
    return [tag, ...lengthBytes, ...content];
  }

  /** Reads PKCS#8 ("PRIVATE KEY") and PKCS#1 ("RSA PRIVATE KEY") PEM data */
  async function importPrivateKey(pem, extractable = false) {
    const match = pem.match(/-----BEGIN ((?:[A-Z]+ )*PRIVATE KEY)-----([^-]*)-----END \1-----/);
    if (!match) {
      throw new Error("Kein privater Schlüssel im PEM-Format gefunden");
    }
    const [, label, content] = match;
    if (label == "ENCRYPTED PRIVATE KEY" || content.includes(":")) {
      throw new Error("Passwortgeschützte Schlüssel werden nicht unterstützt");
    }
    let der = binaryStringToBytes(atob(content.replace(/\s+/g, "")));
    if (label == "RSA PRIVATE KEY") {
      der = new Uint8Array(derElement(0x30, [
        0x02, 0x01, 0x00,
        ...derElement(0x30, [...OID_RSA, 0x05, 0x00]),
        ...derElement(0x04, der),
      ]));
    } else if (label != "PRIVATE KEY") {
      throw new Error(`Nicht unterstützter Schlüsseltyp: ${label}`);
    }

    // The algorithm identifier is located at the start of the PKCS#8 structure
    const start = der.subarray(0, 32);
    if (indexOfBytes(start, OID_ED25519) >= 0) {
      // The seed is an OCTET STRING with 32 bytes, wrapped into another OCTET STRING
      const seedStart = indexOfBytes(der, [0x04, 0x22, 0x04, 0x20]) + 4;
      return {
        type: "ed25519",
        seed: der.slice(seedStart, seedStart + 32),
        key: await crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, extractable, ["sign"]),
      };
    }
    if (indexOfBytes(start, OID_RSA) >= 0) {
      const key = await crypto.subtle.importKey(
        "pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, extractable, ["sign"]
      );
      if (key.algorithm.modulusLength < 1024) {
        throw new Error("RSA-Schlüssel mit weniger als 1024 Bit sind für DKIM nicht zulässig");
      }
      return { type: "rsa", key };
    }
    throw new Error("Nur RSA- und Ed25519-Schlüssel werden unterstützt");
  }

  /**
   * Ed25519 public key for a private key (RFC 8032, 5.1.5).
   * Needed because Thunderbird's WebCrypto cannot export the public part of an imported Ed25519 key.
   * Only used to display the DNS record, signing itself is done by WebCrypto.
   */
  async function deriveEd25519PublicKey(seed) {
    const p = 2n ** 255n - 19n;
    const mod = value => ((value % p) + p) % p;
    const power = (base, exponent) => {
      let result = 1n;
      for (base = mod(base); exponent > 0n; exponent >>= 1n, base = mod(base * base)) {
        if (exponent & 1n) {
          result = mod(result * base);
        }
      }
      return result;
    };
    const invert = value => power(value, p - 2n);
    const d = mod(-121665n * invert(121666n));
    const add = ([x1, y1], [x2, y2]) => {
      const product = mod(d * x1 * x2 * y1 * y2);
      return [
        mod((x1 * y2 + x2 * y1) * invert(1n + product)),
        mod((y1 * y2 + x1 * x2) * invert(1n - product)),
      ];
    };

    const hash = new Uint8Array(await crypto.subtle.digest("SHA-512", seed)).slice(0, 32);
    hash[0] &= 0xf8;
    hash[31] = (hash[31] & 0x7f) | 0x40;
    let scalar = hash.reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n);

    let point = [
      15112221349535400772501151409588531511454012693041857206046113283949847762202n,
      46316835694926478169428394003475163141307993866256225615783033603165251855960n,
    ];
    let result = [0n, 1n];
    for (; scalar > 0n; scalar >>= 1n, point = add(point, point)) {
      if (scalar & 1n) {
        result = add(result, point);
      }
    }
    const encoded = result[1] | ((result[0] & 1n) << 255n);
    return Uint8Array.from({ length: 32 }, (_, index) => Number((encoded >> BigInt(8 * index)) & 0xffn));
  }

  /** Value of the TXT record <selector>._domainkey.<domain> */
  async function createDnsRecord(pem) {
    const { type, key, seed } = await importPrivateKey(pem, true);
    if (type == "ed25519") {
      return `v=DKIM1; k=ed25519; p=${toBase64(await deriveEd25519PublicKey(seed))}`;
    }
    const jwk = await crypto.subtle.exportKey("jwk", key);
    const publicKey = await crypto.subtle.importKey(
      "jwk", { kty: "RSA", n: jwk.n, e: jwk.e }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["verify"]
    );
    return `v=DKIM1; k=rsa; p=${toBase64(await crypto.subtle.exportKey("spki", publicKey))}`;
  }

  async function generateRsaKeyPem() {
    const keyPair = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
      true, ["sign", "verify"]
    );
    const base64 = toBase64(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey));
    return `-----BEGIN PRIVATE KEY-----\n${base64.match(/.{1,64}/g).join("\n")}\n-----END PRIVATE KEY-----\n`;
  }

  /** Existing headers, each instance listed once. From is oversigned, so no second one can be added */
  function selectHeaders(headers) {
    const selected = [];
    for (const name of SIGNED_HEADERS) {
      // Multiple instances have to be signed from bottom to top
      const instances = headers.filter(header => header.name.trim().toLowerCase() == name.toLowerCase()).reverse();
      selected.push(...instances.map(header => ({ name, header })));
      if (name == "From") {
        selected.push({ name, header: null });
      }
    }
    return selected;
  }

  function foldList(names) {
    const lines = [""];
    names.forEach((name, index) => {
      const item = index < names.length - 1 ? `${name}:` : name;
      if (lines[lines.length - 1].length + item.length > 70) {
        lines.push("");
      }
      lines[lines.length - 1] += item;
    });
    return lines.join("\r\n\t ");
  }

  async function createSignatureHeader(headers, bodyHash, { domain, selector, privateKey }, timestamp) {
    const { type, key } = await importPrivateKey(privateKey);
    const selected = selectHeaders(headers);
    const value =
      ` v=1; a=${type}-sha256; c=relaxed/relaxed; d=${domain};\r\n` +
      `\ts=${selector}; t=${timestamp};\r\n` +
      `\th=${foldList(selected.map(entry => entry.name))};\r\n` +
      `\tbh=${bodyHash};\r\n` +
      `\tb=`;

    const signatureInput = selected
      .filter(entry => entry.header)
      .map(entry => canonicalizeHeader(entry.header.name, entry.header.value) + "\r\n")
      .join("") + canonicalizeHeader("DKIM-Signature", value);

    let data = binaryStringToBytes(signatureInput);
    if (type == "ed25519") {
      // RFC 8463: Ed25519 signs the SHA-256 hash, not the header data itself
      data = await crypto.subtle.digest("SHA-256", data);
    }
    const signature = toBase64(await crypto.subtle.sign(key.algorithm.name, key, data));
    return `DKIM-Signature:${value}${signature.match(/.{1,72}/g).join("\r\n\t ")}\r\n`;
  }

  /**
   * Creates one DKIM-Signature header per key configured for the From domain.
   *
   * @param {ArrayBuffer} buffer - Raw message
   * @param {{domain: string, selector: string, privateKey: string}[]} keys
   * @returns {Promise<?string>} null if there is no key for the From domain
   */
  async function sign(buffer, keys, timestamp = Math.floor(Date.now() / 1000)) {
    const message = new Uint8Array(buffer);
    const bodyStart = findBodyStart(message);
    const headers = parseHeaders(bytesToBinaryString(message.subarray(0, bodyStart)));
    const fromDomain = getFromDomain(headers);
    const matchingKeys = keys.filter(key => key.domain == fromDomain);
    if (!matchingKeys.length) {
      return null;
    }
    const bodyHash = toBase64(await crypto.subtle.digest("SHA-256", canonicalizeBody(message.subarray(bodyStart))));
    let result = "";
    for (const key of matchingKeys) {
      result += await createSignatureHeader(headers, bodyHash, key, timestamp);
    }
    return result;
  }

  return { sign, createDnsRecord, generateRsaKeyPem };
})();
