# CWE-284
applicability: native
context: Express "trust proxy"

## Vulnerable
```javascript
>>> app.set("trust proxy", true);        // trusts X-Forwarded-For from anyone

app.get("/admin/metrics", (req, res) => {
>>>   if (req.ip !== "127.0.0.1") return res.sendStatus(403);
  res.json(collectMetrics());
});
```

## Secure
```javascript
+++ app.set("trust proxy", 1);           // exactly one trusted proxy hop in front of us

app.get("/admin/metrics", requireLogin, (req, res) => {
+++   if (!req.user.roles.includes("ops")) return res.sendStatus(403);
  res.json(collectMetrics());
});
```

## Why
With `trust proxy: true`, `req.ip` comes from the left-most `X-Forwarded-For` value — which the client sends. `X-Forwarded-For: 127.0.0.1` unlocks the admin endpoint.

## Fix
Trust only the proxies you actually run, and protect admin features with authentication and roles, not source IPs.
