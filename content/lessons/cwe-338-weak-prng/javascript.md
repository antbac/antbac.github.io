# CWE-338
applicability: native
context: Express + node:crypto

## Vulnerable
```javascript
function generateApiKey() {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let key = "sk_";
  for (let i = 0; i < 40; i++) {
>>>     key += chars[Math.floor(Math.random() * chars.length)];
  }
  return key;
}

app.post("/api/keys", requireLogin, async (req, res) => {
  const key = generateApiKey();
  await db.apiKeys.insert({ userId: req.user.id, key });
  res.json({ key });
});
```

## Secure
```javascript
+++ const crypto = require("node:crypto");

function generateApiKey() {
+++   return "sk_" + crypto.randomBytes(32).toString("base64url");
}

app.post("/api/keys", requireLogin, async (req, res) => {
  const key = generateApiKey();
  const keyHash = crypto.createHash("sha256").update(key).digest("hex");
  await db.apiKeys.insert({ userId: req.user.id, keyHash });
  res.json({ key });
});
```

## Why
V8's `Math.random()` is xorshift128+, with only 128 bits of state that leak through every call. Anyone can create a few keys of their own, feed the characters to a solver, recover the state, and then derive the keys other users are issued afterwards, despite the 40-character length.

## Fix
`crypto.randomBytes` draws from the OS CSPRNG; 32 bytes is 256 bits of entropy, encoded URL-safe. Only a hash of the key is stored, so even a database leak doesn't expose usable keys.
