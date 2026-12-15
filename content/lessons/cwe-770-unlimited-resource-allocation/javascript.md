# CWE-770
applicability: native
context: Express + express-rate-limit

## Vulnerable
```javascript
app.use(express.json({ limit: "50mb" }));

app.get("/api/items", async (req, res) => {
>>>   const limit = Number(req.query.limit ?? 50);
  res.json(await Item.find().limit(limit));
});
```

## Secure
```javascript
import rateLimit from "express-rate-limit";

+++ app.use(express.json({ limit: "100kb" }));
+++ app.use("/api/", rateLimit({ windowMs: 60_000, limit: 120 }));

const MAX_PAGE = 100;

app.get("/api/items", async (req, res) => {
+++   const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), MAX_PAGE);
  const page = Math.max(parseInt(req.query.page, 10) || 0, 0);
  res.json(await Item.find().sort({ _id: 1 }).skip(page * limit).limit(limit));
});
```

## Why
`?limit=0` (no limit in MongoDB!) or `?limit=10000000` loads the entire collection into memory. A 50 MB JSON body limit lets a handful of requests exhaust RAM.

## Fix
Clamp every user-influenced size, keep body limits small, paginate, and rate-limit the API.
