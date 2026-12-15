# CWE-20
applicability: native
context: Express + zod

## Vulnerable
```javascript
app.post("/cart/add", requireLogin, async (req, res) => {
  const product = await db.products.findById(req.body.productId);
>>>   const quantity = Number(req.body.quantity);
  await cart.add(req.user.id, product, quantity, product.price * quantity);
  res.redirect("/cart");
});
```

## Secure
```javascript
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
`Number()` happily accepts `-3`, `0.5`, `1e9` and even `0x10` (16), and returns `NaN` for junk like `abc`. Negative quantities cancel out other items in the cart, and `NaN` slips past range checks (every comparison with `NaN` is false) and then turns every total it touches into `NaN`.

## Fix
Validate shape, type and business ranges with a schema at the trust boundary and only work with the parsed result.
