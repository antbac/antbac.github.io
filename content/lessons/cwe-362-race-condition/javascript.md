# CWE-362
applicability: native
context: Express + node-postgres gift card spending

## Vulnerable
```javascript
app.post("/giftcards/:id/spend", requireAuth, async (req, res) => {
  const amount = Number(req.body.amount);
  if (!(amount > 0)) return res.status(400).json({ error: "Invalid amount" });
  const { rows } = await pool.query(
    "SELECT balance FROM gift_cards WHERE id = $1 AND owner_id = $2",
    [req.params.id, req.user.id]
  );
>>>   if (!rows.length || rows[0].balance < amount) {
    return res.status(402).json({ error: "Insufficient balance" });
  }
>>>   await pool.query("UPDATE gift_cards SET balance = $1 WHERE id = $2",
>>>     [rows[0].balance - amount, req.params.id]);
  await createOrder(req.user.id, amount);
  res.json({ ok: true });
});
```

## Secure
```javascript
app.post("/giftcards/:id/spend", requireAuth, async (req, res) => {
  const amount = Number(req.body.amount);
  if (!(amount > 0)) return res.status(400).json({ error: "Invalid amount" });
+++   const { rowCount } = await pool.query(
+++     `UPDATE gift_cards SET balance = balance - $1
+++      WHERE id = $2 AND owner_id = $3 AND balance >= $1`,
+++     [amount, req.params.id, req.user.id]
+++   );
+++   if (rowCount !== 1) {
    return res.status(402).json({ error: "Insufficient balance" });
  }
  await createOrder(req.user.id, amount);
  res.json({ ok: true });
});
```

## Why
Each request reads the balance, checks it in JavaScript, and writes back a value it computed from that earlier read. With a 100 balance and ten parallel requests to spend 100, every request reads 100 and passes the check, ten orders are created, and the balance is just set to 0 ten times.

## Fix
`balance = balance - $1 … AND balance >= $1` makes the database do the check and the subtraction in one statement on the current row value. Concurrent requests are serialized on the row lock, so once the money is gone the remaining requests update 0 rows and are refused.
