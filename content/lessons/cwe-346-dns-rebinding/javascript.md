# CWE-346
applicability: native
context: Express, a local development dashboard

## Vulnerable
```javascript
const app = express();
const UI = "http://localhost:4000";

app.use((req, res, next) => {
  const origin = req.headers.origin;
>>>   if (origin && origin !== UI) return res.sendStatus(403);
  next();
});

app.get("/api/env", (req, res) => res.json(process.env));

app.listen(4000, "127.0.0.1");
```

## Secure
```javascript
const app = express();
const UI = "http://localhost:4000";
+++ const HOSTS = new Set(["localhost:4000", "127.0.0.1:4000"]);

app.use((req, res, next) => {
  const origin = req.headers.origin;
+++   if (!HOSTS.has(req.headers.host)) return res.sendStatus(403);
  if (origin && origin !== UI) return res.sendStatus(403);
  next();
});

app.get("/api/env", (req, res) => res.json(process.env));

app.listen(4000, "127.0.0.1");
```

## Why
The check refuses requests that name a foreign origin, and lets requests *without* an `Origin` through. It has to, because browsers leave the header out when a page sends a `GET` to its own site. But after DNS rebinding, the attacker's page at `http://evil.example:4000` *is* on "its own site" as far as the browser knows. Its `GET /api/env` has no `Origin`, passes, and the page reads every key in the environment.

## Fix
`Host` is in every request, and the browser fills in the name from the URL it is requesting: here `evil.example:4000`, which isn't in the set. The comparison is exact, port included. The `Origin` check stays, because it does a different job: it stops ordinary cross-site requests sent directly to `localhost:4000`, whose `Host` is correct. A dashboard that shows secrets should also ask for a token.
