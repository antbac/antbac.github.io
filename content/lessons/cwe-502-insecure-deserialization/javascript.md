# CWE-502
applicability: native
context: Express + node-serialize

## Vulnerable
```javascript
import serialize from "node-serialize";

app.get("/dashboard", (req, res) => {
  const raw = Buffer.from(req.cookies.prefs ?? "", "base64").toString();
>>>   const prefs = serialize.unserialize(raw);
  res.render("dashboard", { theme: prefs.theme });
});
```

## Secure
```javascript
// cookie-parser with a secret enables signed cookies: res.cookie("prefs", value, { signed: true })
app.use(cookieParser(process.env.COOKIE_SECRET));

app.get("/dashboard", (req, res) => {
  let prefs = {};
  try {
+++     prefs = JSON.parse(req.signedCookies.prefs ?? "{}");   // data only, tamper-proof
  } catch { /* ignore malformed cookie */ }
+++   const theme = prefs.theme === "dark" ? "dark" : "light";
  res.render("dashboard", { theme });
});
```

## Why
`node-serialize` revives functions: a cookie containing `{"x":"_$$ND_FUNC$$_function(){require('child_process').exec('...')}()"}` executes as soon as it's unserialized.

## Fix
Use `JSON.parse` (pure data), sign what you round-trip through the client, and validate every field you read back.
