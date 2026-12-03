# CWE-20
applicability: native
context: Express + zod

## Vulnerable
```js
app.post("/cart/add", requireLogin, async (req, res) => {
  const product = await db.products.findById(req.body.productId);
>>>   const quantity = Number(req.body.quantity);
  await cart.add(req.user.id, product, quantity, product.price * quantity);
  res.redirect("/cart");
});
```

## Secure
```js
import { z } from "zod";

+++ const AddToCart = z.object({
+++   productId: z.string().uuid(),
+++   quantity: z.coerce.number().int().min(1).max(100),
+++ });

app.post("/cart/add", requireLogin, async (req, res) => {
+++   const parsed = AddToCart.safeParse(req.body);
+++   if (!parsed.success) return res.status(400).json(parsed.error.flatten());
  const { productId, quantity } = parsed.data;
  const product = await db.products.findById(productId);
  if (!product) return res.sendStatus(404);
  await cart.add(req.user.id, product, quantity, product.price * quantity);
  res.redirect("/cart");
});
```

## Why
`Number()` accepts `-3`, `0.5`, `1e9` and returns `NaN` for junk. Negative quantities produce negative totals; `NaN` poisons every calculation after it.

## Fix
Validate shape, type and business ranges with a schema at the trust boundary and only work with the parsed result.
