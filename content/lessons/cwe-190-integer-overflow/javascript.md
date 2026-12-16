# CWE-190
applicability: native
context: Express

## Vulnerable
```javascript
app.post("/orders", requireLogin, async (req, res) => {
  const product = await Product.findById(req.body.productId);
  if (!product) return res.sendStatus(404);
  if (!(req.body.quantity > 0)) return res.status(400).send("bad quantity");
>>>   const quantity = req.body.quantity | 0;
  const totalCents = product.priceCents * quantity;
  if (req.user.balanceCents < totalCents) return res.sendStatus(402);
  await req.user.debit(totalCents);
  res.json(await Order.place(req.user, product, quantity, totalCents));
});
```

## Secure
```javascript
const MAX_QUANTITY = 1000;

app.post("/orders", requireLogin, async (req, res) => {
  const product = await Product.findById(req.body.productId);
  if (!product) return res.sendStatus(404);
+++   const quantity = req.body.quantity;
+++   if (!Number.isSafeInteger(quantity) || quantity < 1 || quantity > MAX_QUANTITY) {
    return res.status(400).send("bad quantity");
  }
  const totalCents = product.priceCents * quantity;
  if (req.user.balanceCents < totalCents) return res.sendStatus(402);
  await req.user.debit(totalCents);
  res.json(await Order.place(req.user, product, quantity, totalCents));
});
```

## Why
The check sees the JSON number as a double, but `| 0` converts it to a 32-bit signed integer. `quantity: 4294967295` passes `> 0` and becomes −1, so the total is negative, the balance check passes and `debit` credits the attacker.

## Fix
The value that is checked is the value that is used. `Number.isSafeInteger` rejects fractions, strings, `NaN` and numbers too large to be exact, and the upper bound keeps `priceCents * quantity` far below 2^53, where doubles stop representing every integer.
