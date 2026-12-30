# CWE-524
applicability: native
context: Express behind a CDN that follows Cache-Control

## Vulnerable
```javascript
app.use((req, res, next) => {
>>>   res.set("Cache-Control", "public, max-age=300"); // make the site faster
  next();
});
app.use("/assets", express.static("public"));

app.get("/account", requireLogin, async (req, res) => {
  const user = await db.users.findById(req.session.userId);
  res.render("account", { user });
});
```

## Secure
```javascript
+++ app.use("/assets", express.static("public", { maxAge: "5m" }));

app.use((req, res, next) => {
+++   res.set("Cache-Control", "private, no-store");
  next();
});

app.get("/account", requireLogin, async (req, res) => {
  const user = await db.users.findById(req.session.userId);
  res.render("account", { user });
});
```

## Why
The header was meant for images and scripts, but the middleware runs for every route. `public` tells the CDN that it may store `/account` and give the copy to anyone who asks for that address in the next five minutes. Those requests never reach the server, so `requireLogin` doesn't run for them, and the visitor doesn't even need an account.

## Fix
Private is now the default, and only the static files opt out. The order matters: `express.static` comes first, so it answers for `/assets` with its own `public, max-age=300`. Placed after the middleware, it would keep the `private, no-store` that is already set. A route added next year is safe without anyone thinking of it.
