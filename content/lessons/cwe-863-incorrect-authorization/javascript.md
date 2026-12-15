# CWE-863
applicability: native
context: Express + jsonwebtoken

## Vulnerable
```javascript
import jwt from "jsonwebtoken";

app.post("/admin/promote", async (req, res) => {
  const token = req.headers.authorization?.replace("Bearer ", "");
>>>   const claims = jwt.decode(token);              // decodes, does NOT verify
>>>   if (claims?.role !== "admin") return res.sendStatus(403);
  await db.users.update(req.body.userId, { role: "admin" });
  res.sendStatus(204);
});
```

## Secure
```javascript
import jwt from "jsonwebtoken";

app.post("/admin/promote", async (req, res) => {
  const token = req.headers.authorization?.replace("Bearer ", "") ?? "";
  let claims;
  try {
+++     claims = jwt.verify(token, PUBLIC_KEY, {
+++       algorithms: ["RS256"], issuer: "https://auth.example.com", audience: "admin-api",
+++     });
  } catch {
    return res.sendStatus(401);
  }
  if (claims.role !== "admin") return res.sendStatus(403);
  await db.users.update(req.body.userId, { role: "admin" });
  res.sendStatus(204);
});
```

## Why
The check exists but trusts unverified data: anyone can craft a token with `"role": "admin"` because `jwt.decode` never checks the signature.

## Fix
Use `jwt.verify` with a pinned algorithm, issuer and audience, then authorize based on the verified claims.
