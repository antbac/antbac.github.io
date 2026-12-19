# CWE-323
applicability: native
context: Node.js crypto (encrypted session cookie)

## Vulnerable
```javascript
const crypto = require("node:crypto");

const key = Buffer.from(process.env.COOKIE_KEY, "base64");
>>> const iv = Buffer.from(process.env.COOKIE_IV, "base64");

function sealSession(session) {
>>>   const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(session), "utf8"), cipher.final()]);
  return Buffer.concat([data, cipher.getAuthTag()]).toString("base64url");
}
```

## Secure
```javascript
const crypto = require("node:crypto");

const key = Buffer.from(process.env.COOKIE_KEY, "base64");

function sealSession(session) {
+++   const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(session), "utf8"), cipher.final()]);
+++   return Buffer.concat([iv, data, cipher.getAuthTag()]).toString("base64url");
}
```

## Why
The IV comes from configuration, so every cookie for every user is encrypted with the same key and IV. Session JSON is highly predictable (`{"userId":`), so an attacker XORs their own cookie with its known plaintext to get the keystream, reads other users' cookies, and with two tags under the same IV can forge a cookie such as `{"userId":1,"role":"admin"}` that passes the GCM check.

## Fix
`crypto.randomBytes(12)` gives each cookie its own 96-bit IV from the CSPRNG, and the IV is sent in front of the ciphertext so the server can decrypt. An IV is not a secret and never belongs in configuration; only the key does.
