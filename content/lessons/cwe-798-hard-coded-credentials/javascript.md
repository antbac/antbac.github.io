# CWE-798
applicability: native
context: Express, jsonwebtoken, Stripe

## Vulnerable
```javascript
import express from "express";
import jwt from "jsonwebtoken";
import Stripe from "stripe";

>>> const stripe = new Stripe("sk_live_EXAMPLE_not_a_real_key");
>>> const JWT_SECRET = process.env.JWT_SECRET || "dev-secret";

const app = express();
app.post("/login", async (req, res) => {
  const user = await checkLogin(req.body);
  res.json({ token: jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET) });
});
```

## Secure
```javascript
import express from "express";
import jwt from "jsonwebtoken";
import Stripe from "stripe";

+++ const { STRIPE_SECRET_KEY, JWT_SECRET } = process.env;
+++ if (!STRIPE_SECRET_KEY || !JWT_SECRET) {
+++   throw new Error("Missing STRIPE_SECRET_KEY or JWT_SECRET"); // fail closed, no defaults
+++ }
const stripe = new Stripe(STRIPE_SECRET_KEY);

const app = express();
app.post("/login", async (req, res) => {
  const user = await checkLogin(req.body);
  res.json({ token: jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET) });
});
```

## Why
The live Stripe key is in the source, so anyone who reads the repo can issue refunds or read customer data. The JWT secret looks safe, but if `JWT_SECRET` is ever unset in production, tokens are signed with `"dev-secret"`, which is printed right there: an attacker can mint `{"role": "admin"}` tokens. And if this file is ever bundled for the browser, every visitor gets both secrets.

## Fix
Secrets are read only from the environment (filled from a secrets manager or the platform's secret store), and the process crashes at startup if they are missing. Keep `.env` files in `.gitignore` and run a scanner such as gitleaks in CI. (When this lesson was written, GitHub push protection rejected the first draft because the sample key looked real enough. That is exactly the safety net you want.)
