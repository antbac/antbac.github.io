# CWE-1333
applicability: native
context: Express

## Vulnerable
```javascript
app.get("/api/products/search", (req, res) => {
  const q = String(req.query.q ?? "");
>>>   const pattern = new RegExp(q, "i");
>>>   res.json(catalog.filter((p) => pattern.test(p.name)));
});
```

## Secure
```javascript
const MAX_QUERY = 100;

app.get("/api/products/search", (req, res) => {
  const q = String(req.query.q ?? "").toLowerCase();
+++   if (q.length > MAX_QUERY) return res.status(400).json({ error: "query too long" });
+++   res.json(catalog.filter((p) => p.name.toLowerCase().includes(q)));
});
```

## Why
The search term becomes the regex itself, so the attacker chooses the pattern. `?q=(.*.*)*!` against a product name of a couple of dozen characters ran for over a minute in our test, and while it runs Node's single event-loop thread serves no one else.

## Fix
A case-insensitive substring search does what the feature needs without any regex engine, and the length cap bounds the work per request. If you do need regex features, escape the input (`RegExp.escape(q)` in Node 24 and later) or use a linear-time engine such as the `re2` package. Never pass request input to MongoDB's `$regex` either: there the database does the backtracking.
