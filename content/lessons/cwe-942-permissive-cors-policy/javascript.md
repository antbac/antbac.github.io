# CWE-942
applicability: native
context: Express + cors

## Vulnerable
```javascript
const cors = require("cors");

>>> app.use(cors({ origin: true, credentials: true }));   // origin: true = echo the request's Origin

app.get("/api/me", requireLogin, (req, res) => {
  res.json({ email: req.user.email, apiKey: req.user.apiKey });
});
```

## Secure
```javascript
const cors = require("cors");

app.use(cors({
+++   origin: ["https://app.example.com"],   // exact match against this list
  credentials: true,
}));

app.get("/api/me", requireLogin, (req, res) => {
  res.json({ email: req.user.email, apiKey: req.user.apiKey });
});
```

## Why
In the `cors` package, `origin: true` means "reflect the request's origin". Together with `credentials: true`, every website can read `/api/me` with the visitor's session cookie.

## Fix
With an array, `cors` only sets `Access-Control-Allow-Origin` when the request's origin is exactly one of the listed origins (and sends `Vary: Origin`). Other sites' requests may still arrive, but their scripts can't read the response.
