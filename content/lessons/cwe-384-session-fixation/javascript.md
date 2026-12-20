# CWE-384
applicability: native
context: Express + express-session

## Vulnerable
```javascript
app.post("/login", async (req, res) => {
  const user = await users.verifyPassword(req.body.email, req.body.password);
  if (!user) return res.status(401).render("login", { error: "Invalid login" });

>>>   req.session.userId = user.id;
  res.redirect("/dashboard");
});
```

## Secure
```javascript
app.post("/login", async (req, res, next) => {
  const user = await users.verifyPassword(req.body.email, req.body.password);
  if (!user) return res.status(401).render("login", { error: "Invalid login" });

+++   req.session.regenerate((err) => {   // new ID, old session destroyed
    if (err) return next(err);
    req.session.userId = user.id;
    req.session.save((err) => (err ? next(err) : res.redirect("/dashboard")));
  });
});
```

## Why
`req.session` is the session the browser came in with, so `userId` is attached to the pre-login session ID. If an attacker made the victim's browser use a `connect.sid` they obtained by visiting the site themselves, that ID is now an authenticated session they can use.

## Fix
`req.session.regenerate()` destroys the old session in the store and creates a fresh one with a new ID, so the user is stored in a session only the victim's browser knows. Saving before redirecting makes sure the new session is in the store before the next request arrives.
