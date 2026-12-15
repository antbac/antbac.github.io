# CWE-200
applicability: native
context: Express

## Vulnerable
```javascript
app.get("/api/me", requireLogin, async (req, res) => {
  const user = await db.users.findById(req.user.id);
>>>   res.json(user);                     // includes passwordHash, resetToken, ...
});

app.use((err, req, res, next) => {
>>>   res.status(500).json({ message: err.message, stack: err.stack });
});
```

## Secure
```javascript
import crypto from "node:crypto";

app.disable("x-powered-by");

app.get("/api/me", requireLogin, async (req, res) => {
  const user = await db.users.findById(req.user.id);
+++   res.json({ id: user.id, name: user.name, email: user.email });
});

app.use((err, req, res, next) => {
  const ref = crypto.randomUUID();
  logger.error({ ref, err });                         // full details server-side only
+++   res.status(500).json({ message: "Internal error", ref });
});
```

## Why
Returning the raw database document leaks password hashes and reset tokens. Stack traces reveal file paths, dependency versions and code structure.

## Fix
Build responses from an explicit allow-list of fields (a DTO or serializer). Return generic errors with a reference ID and keep details in logs.
