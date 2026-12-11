# CWE-208
applicability: native
context: Express + node:crypto (admin API token)

## Vulnerable
```javascript
const ADMIN_TOKEN = process.env.ADMIN_TOKEN;

function requireAdmin(req, res, next) {
  const header = req.get("Authorization") || "";
  const token = header.replace(/^Bearer /, "");
>>>   if (token !== ADMIN_TOKEN) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
}

app.post("/admin/reindex", requireAdmin, reindexHandler);
```

## Secure
```javascript
const crypto = require("node:crypto");
+++ const sha256 = (s) => crypto.createHash("sha256").update(s).digest();
+++ const ADMIN_TOKEN_HASH = sha256(process.env.ADMIN_TOKEN);

function requireAdmin(req, res, next) {
  const header = req.get("Authorization") || "";
  const token = header.replace(/^Bearer /, "");
+++   if (!crypto.timingSafeEqual(sha256(token), ADMIN_TOKEN_HASH)) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
}

app.post("/admin/reindex", requireAdmin, reindexHandler);
```

## Why
`!==` returns as soon as one character differs, so a guess with the correct first character is rejected a few nanoseconds later than one without. Averaged over thousands of requests, that difference ranks the candidates, and the token falls one character at a time.

## Fix
Both sides are hashed to 32-byte SHA-256 digests and compared with `crypto.timingSafeEqual`, whose running time doesn't depend on where the bytes differ. Hashing first also gives equal-length buffers, which `timingSafeEqual` requires (it throws a `RangeError` otherwise).
