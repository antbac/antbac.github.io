# CWE-862
applicability: native
context: Express

## Vulnerable
```javascript
app.delete("/api/users/:id", requireLogin, async (req, res) => {
>>>   await db.users.delete(req.params.id);
  res.sendStatus(204);
});
```

## Secure
```javascript
const requireRole = (role) => (req, res, next) =>
+++   req.user?.roles.includes(role) ? next() : res.sendStatus(403);

+++ app.delete("/api/users/:id", requireLogin, requireRole("admin"), async (req, res) => {
  await db.users.delete(req.params.id);
  res.sendStatus(204);
});
```

## Why
`requireLogin` only checks that *someone* is logged in. Any user can open the developer tools, copy the request the admin page would send, and fire `DELETE /api/users/1` themselves. Hiding the button in the admin UI doesn't stop a request that never goes near the UI.

## Fix
Authorize every privileged route on the server with a reusable middleware, so the rule is visible right in the route definition.
