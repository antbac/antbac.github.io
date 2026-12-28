# CWE-294
applicability: native
context: Express + better-sqlite3 (this provider signs only the body; signatureOk checks that HMAC)

## Vulnerable
```javascript
const remember = db.prepare("INSERT OR IGNORE INTO webhook_events (id) VALUES (?)");
const addCredit = db.prepare("UPDATE wallets SET balance = balance + ? WHERE id = ?");

const processOnce = db.transaction((id, event) => {
  if (remember.run(id).changes === 1) addCredit.run(event.amount, event.wallet);
});

app.post("/hooks/payments", express.raw({ type: "application/json" }), (req, res) => {
  if (!signatureOk(req.body, req.get("x-signature"))) return res.sendStatus(401);
  const event = JSON.parse(req.body);
>>>   processOnce(req.get("x-delivery-id"), event);
  res.sendStatus(204);
});
```

## Secure
```javascript
const remember = db.prepare("INSERT OR IGNORE INTO webhook_events (id) VALUES (?)");
const addCredit = db.prepare("UPDATE wallets SET balance = balance + ? WHERE id = ?");

const processOnce = db.transaction((id, event) => {
  if (remember.run(id).changes === 1) addCredit.run(event.amount, event.wallet);
});

app.post("/hooks/payments", express.raw({ type: "application/json" }), (req, res) => {
  if (!signatureOk(req.body, req.get("x-signature"))) return res.sendStatus(401);
  const event = JSON.parse(req.body);
+++   processOnce(event.id, event);
  res.sendStatus(204);
});
```

## Why
This handler does look for duplicates, but by the `x-delivery-id` header, and the signature covers only the body. The attacker sends the captured body and signature with a different `x-delivery-id` each time. The signature still matches, the ID is always new, and the credit is added again.

## Fix
`event.id` is part of the signed body, so changing it breaks the signature. Every copy now has the same ID, and `INSERT OR IGNORE` changes no rows after the first one. There is no signed timestamp to check here, so the rows in `webhook_events` must be kept: delete an ID, and its message can be replayed.
