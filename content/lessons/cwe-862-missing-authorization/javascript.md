# CWE-862
applicability: native
context: Express

## Vulnerable
```js
app.delete("/api/users/:id", requireLogin, async (req, res) => {
>>>   await db.users.delete(req.params.id);
  res.sendStatus(204);
});
```

## Secure
```js
const requireRole = (role) => (req, res, next) =>
+++   req.user?.roles.includes(role) ? next() : res.sendStatus(403);

+++ app.delete("/api/users/:id", requireLogin, requireRole("admin"), async (req, res) => {
  await db.users.delete(req.params.id);
  res.sendStatus(204);
});
```

## Why
`requireLogin` only checks that *someone* is logged in. Any user can call `DELETE /api/users/1` — hiding the button in the admin UI doesn't stop a direct request.

## Fix
Authorize every privileged route on the server with a reusable middleware, so the rule is visible right in the route definition.
