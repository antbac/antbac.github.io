# CWE-295
applicability: native
context: Node.js https + axios

## Vulnerable
```javascript
const https = require("node:https");
const axios = require("axios");

>>> const agent = new https.Agent({ rejectUnauthorized: false });

async function charge(customerId, amountCents, apiKey) {
  const { data } = await axios.post(
    "https://billing.internal.example/api/charge",
    { customer: customerId, amount: amountCents },
    { headers: { Authorization: `Bearer ${apiKey}` }, httpsAgent: agent, timeout: 10000 }
  );
  return data;
}
```

## Secure
```javascript
const fs = require("node:fs");
const https = require("node:https");
const axios = require("axios");

+++ const agent = new https.Agent({ ca: fs.readFileSync("/etc/ssl/certs/internal-ca.pem") });

async function charge(customerId, amountCents, apiKey) {
  const { data } = await axios.post(
    "https://billing.internal.example/api/charge",
    { customer: customerId, amount: amountCents },
    { headers: { Authorization: `Bearer ${apiKey}` }, httpsAgent: agent, timeout: 10000 }
  );
  return data;
}
```

## Why
`rejectUnauthorized: false` tells Node to finish the TLS handshake even when the certificate is self-signed, expired or for another host, so an interceptor gets the API key. The process-wide `NODE_TLS_REJECT_UNAUTHORIZED=0` is the same bug for every connection.

## Fix
Give the agent the internal CA with `ca`. Node then verifies the chain against that CA (for this agent only, replacing the default roots) and still checks the hostname. For a process-wide extra CA, use `NODE_EXTRA_CA_CERTS`.
