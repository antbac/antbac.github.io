# CWE-306
applicability: native
context: Express

## Vulnerable
```js
app.post("/internal/reset-config", async (req, res) => {
>>>   await config.resetToDefaults();
  res.send("ok");
});
```

## Secure
```js
const PUBLIC_PATHS = new Set(["/login", "/health"]);

// Deny by default: every route requires a session unless explicitly public
+++ app.use((req, res, next) =>
+++   PUBLIC_PATHS.has(req.path) || req.session?.userId ? next() : res.sendStatus(401));

app.post("/internal/reset-config", requireRole("admin"), async (req, res) => {
  await config.resetToDefaults();
  res.send("ok");
});
```

## Why
The route has no authentication at all. Hidden or "internal" URLs get discovered through JS bundles, logs and scanners.

## Fix
Install authentication globally with an explicit allow-list of public paths, so a forgotten check fails closed. Then authorize the specific action.
