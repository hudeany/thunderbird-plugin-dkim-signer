# DKIM Signer for Thunderbird

A Thunderbird add-on that signs outgoing emails locally with [DKIM](https://www.rfc-editor.org/rfc/rfc6376), before they are sent to the SMTP server.
It is meant for people who send emails with their own domain through a mail provider that does not create DKIM signatures for it.

## Compatibility

| Thunderbird version | Status |
|---|---|
| 139 and older | not supported |
| 140 ESR | supported, tested with 140.7.1 |
| 141 to 152 | installable, not tested |
| 153 ESR | supported, tested with 153.9.0 |
| 154 and newer | installable, not tested |

The add-on is a so-called *experiment add-on*. The official add-on API gives no access to the final message, so this add-on hooks into an internal function of Thunderbird (`MessageSend._deliverAsMail`), which can change with any new version.

There is no upper version limit, so the add-on stays active after a Thunderbird update. If the internal function is missing in a new version, emails are sent **without** a DKIM signature. In this case the settings page opens at each start of Thunderbird and shows a warning.

> **Note:** After an update of Thunderbird to a new major version, send a test email to another mailbox and check that it is still signed.

## Features

- **RSA-SHA256 and Ed25519-SHA256** ([RFC 8463](https://www.rfc-editor.org/rfc/rfc8463)), canonicalization `relaxed/relaxed`
- **Signs the final message**: including attachments, `Date` and `Message-ID`, without the `Bcc` header
- **Multiple domains**: the key is selected by the domain of the `From` address
- **Multiple keys per domain**: one signature is created for each key, for example RSA and Ed25519
- **Key generation**: creates 2048 bit RSA keys and shows the matching DNS record
- **Works with "Send Later"**
- **No unsigned emails by accident**: if signing fails, the email is not sent
- **No external dependencies**, uses the cryptography built into Thunderbird

## Requirements

- You can create DNS records for the domain of your sender address. This is not possible for addresses of mail providers like gmail.com.
- Your mail provider does not modify signed headers or the content of your emails.

If your mail provider can create DKIM signatures for your domain, use that instead. You do not need this add-on then.

## Installation

1. Download the `.xpi` file from the [releases](https://github.com/hudeany/thunderbird-plugin-dkim-signer/releases). In Firefox use right click and "Save Link As...", otherwise Firefox tries to install the add-on itself.
2. Open **Add-ons and Themes** in the Thunderbird menu.
3. Click the gear icon and select **Install Add-on From File...**.
4. Select the `.xpi` file and confirm the installation.

Thunderbird warns that the add-on has full access to Thunderbird and your computer. This warning is shown for all experiment add-ons.

There are no automatic updates. To update, install the new `.xpi` file over the existing version, your keys are kept.

> **Warning:** Do not uninstall the old version before an update. Uninstalling the add-on deletes all configured keys. Keep a copy of your private keys outside of Thunderbird.

## Configuration

1. Open the settings of **DKIM Signer** in the add-on manager.
2. Enter the domain of your sender address and a selector, for example `thunderbird`. Use a selector that is not used by any other mail system of this domain.
3. Paste an existing private key, or generate a new one with **Generate new RSA key**. Copy a generated key to a safe place before saving, because it is not displayed again.
4. Click **Save**. The page then shows the DNS record for this key.
5. Create this TXT record in the DNS of your domain:

```
thunderbird._domainkey.example.org    TXT    "v=DKIM1; k=rsa; p=MIIBIjANBg..."
```

Signing starts as soon as the key is saved, so create the DNS record before you send the next email.

To check the result, send an email to a mailbox of another provider and look for `dkim=pass` in the `Authentication-Results` header of the received message.

### Private keys

Supported are PEM files without password: PKCS#8 (`BEGIN PRIVATE KEY`) and, for RSA, PKCS#1 (`BEGIN RSA PRIVATE KEY`).
Keys can also be created with OpenSSL:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out dkim-rsa.pem
openssl genpkey -algorithm ed25519 -out dkim-ed25519.pem
```

Not all mail servers can verify Ed25519 signatures. Use an Ed25519 key only in addition to an RSA key, with a selector of its own.

## Security

The private key is stored **unencrypted** in the Thunderbird profile. Everyone with access to the profile can sign emails for your domain.
Use a separate key and selector for each computer. If a key is lost or stolen, remove its DNS record.

## Limitations

- Emails from domains without a configured key are sent unsigned.
- Only accounts with an SMTP server are supported, Exchange accounts (EWS, Graph) are not signed.
- The key domain must be identical to the domain of the `From` address. A key for `example.org` is not used for `mail.example.org`.
- The copy in the "Sent" folder does not contain the signature.
- S/MIME and OpenPGP messages have not been tested yet.

## Build

Requires Java and [Apache Ant](https://ant.apache.org):

```bash
ant
```

This creates `build/thunderbird-plugin-dkim-signer-<version>.xpi`.
The version is read from the file `build.version`, if it exists, otherwise from `manifest.json`.

## Project structure

| File | Content |
|---|---|
| `manifest.json` | Add-on description and minimum Thunderbird version |
| `api/` | Experiment API, hooks into sending of messages |
| `background.js` | Connects the API with the signing |
| `dkim.js` | DKIM signing and key handling |
| `options/` | Settings page |

### Supporting a new Thunderbird version

1. Check in the Thunderbird source code (`mailnews/compose/src/MessageSend.sys.mjs`) that `_deliverAsMail` still exists and sends the file `_deliveryFile`.
2. Send test emails: plain text, HTML with attachment, with Bcc and with "Send Later".
3. Add the version to the table in section [Compatibility](#compatibility).

## License

[MIT License](LICENSE.txt)
