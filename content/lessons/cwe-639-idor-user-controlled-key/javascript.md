# CWE-639
applicability: native
context: Express + Mongoose

## Vulnerable
```javascript
app.get("/invoices/:id", requireLogin, async (req, res) => {
>>>   const invoice = await Invoice.findById(req.params.id);
  if (!invoice) return res.sendStatus(404);
  res.json(invoice);
});
```

## Secure
```javascript
app.get("/invoices/:id", requireLogin, async (req, res) => {
+++   const invoice = await Invoice.findOne({ _id: req.params.id, ownerId: req.user.id });
  if (!invoice) return res.sendStatus(404);
  res.json(invoice);
});
```

## Why
`findById` returns the invoice no matter who asks, so any logged-in user can read any invoice by swapping the ID in the URL. MongoDB ObjectIds look random but aren't: they are a timestamp, a value that stays the same for each server process, and a counter, so IDs created around the same time are easy to predict, and they leak in URLs, logs and emails anyway.

## Fix
Include the owner (or tenant) in every lookup, update and delete so the database only returns records the user may access.
