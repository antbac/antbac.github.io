# CWE-639
applicability: native
context: Express + Mongoose

## Vulnerable
```js
app.get("/invoices/:id", requireLogin, async (req, res) => {
>>>   const invoice = await Invoice.findById(req.params.id);
  if (!invoice) return res.sendStatus(404);
  res.json(invoice);
});
```

## Secure
```js
app.get("/invoices/:id", requireLogin, async (req, res) => {
+++   const invoice = await Invoice.findOne({ _id: req.params.id, ownerId: req.user.id });
  if (!invoice) return res.sendStatus(404);
  res.json(invoice);
});
```

## Why
Any logged-in user can read any invoice by swapping the ID in the URL. ObjectIds look random but are partly sequential and leak in URLs, logs and emails.

## Fix
Include the owner (or tenant) in every lookup, update and delete so the database only returns records the user may access.
