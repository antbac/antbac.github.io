# CWE-601
applicability: native
context: Express + express-session

## Vulnerable
```javascript
app.post("/login", async (req, res) => {
  const user = await authenticate(req.body.username, req.body.password);
  if (!user) return res.status(401).render("login", { error: "Invalid credentials" });
  req.session.userId = user.id;
>>>   res.redirect(req.query.next || "/");
});
```

## Secure
```javascript
// Only paths on this site: "/cart" yes; "//evil.example", "/\evil.example", "https://…" no
function safeNext(next) {
+++   if (typeof next !== "string" || !next.startsWith("/") || next.startsWith("//")) return "/";
+++   if (/[\\\x00-\x1f\x7f]/.test(next)) return "/";
  return next;
}

app.post("/login", async (req, res) => {
  const user = await authenticate(req.body.username, req.body.password);
  if (!user) return res.status(401).render("login", { error: "Invalid credentials" });
  req.session.userId = user.id;
+++   res.redirect(safeNext(req.query.next));
});
```

## Why
`res.redirect` sends whatever it is given, so `/login?next=https://evil.example/login` turns your login page into a springboard to a phishing copy of it.

## Fix
`safeNext` accepts only a string that is a path on this site. It also rejects the type confusion Express allows (`?next=a&next=b` arrives as an array), backslashes and control characters, and falls back to `/`.
