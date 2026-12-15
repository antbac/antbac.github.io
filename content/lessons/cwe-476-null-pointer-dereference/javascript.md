# CWE-476
applicability: native
context: Express 4 async handler

## Vulnerable
```javascript
app.get("/users/:id/city", async (req, res) => {
  const user = await db.users.findById(req.params.id);    // null when not found
>>>   res.json({ city: user.address.city });
});
```

## Secure
```javascript
app.get("/users/:id/city", async (req, res) => {
  const user = await db.users.findById(req.params.id);
+++   if (!user?.address) return res.sendStatus(404);
  res.json({ city: user.address.city });
});
```

## Why
For an unknown ID, `user` is `null` and `user.address` throws a `TypeError`. In Express 4 an async handler's rejection isn't caught by Express — on modern Node an unhandled rejection terminates the whole process, so one request takes the service down.

## Fix
Check for `null`/`undefined` (optional chaining helps) and return 404. TypeScript with `strictNullChecks` flags these at compile time; Express 5 also forwards async errors to the error handler.
