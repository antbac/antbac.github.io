# CWE-347
applicability: native
context: Express, node:crypto / jose

## Vulnerable
```javascript
import crypto from "node:crypto";
import fs from "node:fs";

const PUBLIC_KEY = fs.readFileSync("keys/auth_public.pem");

const VERIFY = {
  HS256: (data, sig, key) => {
    const mac = crypto.createHmac("sha256", key).update(data).digest();
    return mac.length === sig.length && crypto.timingSafeEqual(mac, sig);
  },
  RS256: (data, sig, key) => crypto.verify("sha256", data, key, sig),
};

export function authenticate(req, res, next) {
  const [h, p, s] = (req.get("authorization") ?? "").replace(/^Bearer /, "").split(".");
  try {
    const header = JSON.parse(Buffer.from(h, "base64url"));
>>>     const verify = VERIFY[header.alg];
>>>     if (!verify || !verify(Buffer.from(`${h}.${p}`), Buffer.from(s, "base64url"), PUBLIC_KEY)) {
      return res.sendStatus(401);
    }
    req.user = JSON.parse(Buffer.from(p, "base64url"));
    next();
  } catch {
    res.sendStatus(401);
  }
}
```

## Secure
```javascript
import fs from "node:fs";
import { importSPKI, jwtVerify } from "jose";

+++ const PUBLIC_KEY = await importSPKI(fs.readFileSync("keys/auth_public.pem", "utf8"), "RS256");

export async function authenticate(req, res, next) {
  const token = (req.get("authorization") ?? "").replace(/^Bearer /, "");
  try {
+++     const { payload } = await jwtVerify(token, PUBLIC_KEY, {
+++       algorithms: ["RS256"],
+++       issuer: "https://login.example.com/",
+++       audience: "orders-api",
+++     });
    req.user = payload;
    next();
  } catch {
    res.sendStatus(401);
  }
}
```

## Why
The token's own header chooses the verifier, and both verifiers get the same key. An attacker downloads the public key, writes a header with `"alg": "HS256"` and a payload with `"role": "admin"`, and HMACs it with the PEM bytes as the secret. The server takes the `HS256` branch, computes the same HMAC and accepts it. This is the same shape as the 2026 Hono bug (CVE-2026-22817). The hand-rolled code also never checks `exp`, `iss` or `aud`.

## Fix
`jose` verifies with a typed RSA key object that can only be used for RS256, and `algorithms: ["RS256"]` rejects every other `alg` before the signature is even looked at. It also checks expiry, issuer and audience. Don't write your own JWT parsing; the edge cases are where the bugs are.
