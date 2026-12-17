# CWE-640
applicability: native
context: Express

## Vulnerable
```javascript
app.post("/forgot-password", async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) });
  if (user) {
    const token = await issueResetToken(user); // crypto.randomBytes(32), single-use, 30 min
>>>     const link = `${req.protocol}://${req.get("host")}/reset?token=${token}`;
    await mailer.send(user.email, "Reset your password", `Open ${link} to choose a new password.`);
  }
  res.render("forgot-sent"); // same page whether or not the account exists
});
```

## Secure
```javascript
const PUBLIC_BASE_URL = new URL(process.env.PUBLIC_BASE_URL); // https://shop.example

app.post("/forgot-password", async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) });
  if (user) {
    const token = await issueResetToken(user); // crypto.randomBytes(32), single-use, 30 min
+++     const link = new URL("/reset", PUBLIC_BASE_URL);
+++     link.searchParams.set("token", token);
    await mailer.send(user.email, "Reset your password", `Open ${link} to choose a new password.`);
  }
  res.render("forgot-sent"); // same page whether or not the account exists
});
```

## Why
`req.get("host")` is the raw `Host` header. Mallory requests a reset for Alice with `Host: evil.example`, and Alice receives a genuine email whose link hands her token to Mallory.

## Fix
The link's origin comes from `PUBLIC_BASE_URL`, read once at startup, and `URL` encodes the token. Swapping in `req.hostname` would not help: with `trust proxy` enabled it reads `X-Forwarded-Host`, which an attacker can send too.
