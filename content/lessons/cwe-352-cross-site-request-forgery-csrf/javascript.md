# CWE-352
applicability: native
context: Express + express-session

## Vulnerable
```javascript
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
app.use(express.urlencoded({ extended: false }));

app.post("/account/email", requireLogin, async (req, res) => {
>>>   await db.users.update(req.session.userId, { email: req.body.email });
  res.redirect("/account");
});
```

## Secure
```javascript
import crypto from "node:crypto";

app.use(session({
  secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
+++   cookie: { httpOnly: true, secure: true, sameSite: "lax" },
}));
app.use(express.urlencoded({ extended: false }));

// Give every session a random token and expose it to templates
app.use((req, res, next) => {
  req.session.csrfToken ??= crypto.randomBytes(32).toString("hex");
  res.locals.csrfToken = req.session.csrfToken;   // <input type="hidden" name="_csrf" ...>
  next();
});

+++ function csrfCheck(req, res, next) {
+++   const sent = Buffer.from(String(req.body._csrf ?? ""));
+++   const expected = Buffer.from(req.session.csrfToken);
+++   if (sent.length !== expected.length || !crypto.timingSafeEqual(sent, expected)) {
+++     return res.status(403).send("Invalid CSRF token");
+++   }
+++   next();
+++ }

app.post("/account/email", requireLogin, csrfCheck, async (req, res) => {
  await db.users.update(req.session.userId, { email: req.body.email });
  res.redirect("/account");
});
```

## Why
A page on `evil.example` can auto-submit a form to `/account/email`. The browser sends the session cookie along, so the server happily changes the victim's email.

## Fix
The token lives in the session and is embedded in your own forms; another site can't read it, so it can't forge a valid request. `sameSite: "lax"` stops cross-site POSTs from carrying the cookie at all.
