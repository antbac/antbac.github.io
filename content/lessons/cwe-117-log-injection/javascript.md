# CWE-117
applicability: native
context: Express + pino

## Vulnerable
```javascript
app.post("/login", async (req, res) => {
  const { username, password } = req.body;
  if (!(await checkPassword(username, password))) {
>>>     console.log(`${new Date().toISOString()} WARN login failed user=${username} ip=${req.ip}`);
    return res.status(401).send("Invalid credentials");
  }
  req.session.userId = await userIdFor(username);
  res.redirect("/");
});
```

## Secure
```javascript
+++ const logger = require("pino")();   // one JSON object per line

app.post("/login", async (req, res) => {
  const { username, password } = req.body;
  if (!(await checkPassword(username, password))) {
+++     logger.warn({ user: String(username).slice(0, 64), ip: req.ip }, "login failed");
    return res.status(401).send("Invalid credentials");
  }
  req.session.userId = await userIdFor(username);
  res.redirect("/");
});
```

## Why
The template literal pastes `username` into a text line. A value containing `\n` plus a fake `... INFO login ok user=admin` line forges a second entry, and the format makes it indistinguishable from the real ones.

## Fix
`pino` writes each event as one JSON object and puts the username in its own field. The JSON encoder escapes newlines, quotes and ASCII control characters, so the value can't end the line or impersonate another field. The length cap keeps oversized input out of the log.
