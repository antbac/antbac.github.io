# CWE-294
applicability: native
context: Flask webhook receiver + sqlite3 (signature_ok checks an HMAC over id, timestamp and body)

## Vulnerable
```python
@app.post("/hooks/payments")
def payment_hook():
    msg_id = request.headers.get("webhook-id", "")
    sent_at = request.headers.get("webhook-timestamp", "")
    body = request.get_data()
    if not signature_ok(msg_id, sent_at, body, request.headers.get("webhook-signature", "")):
        abort(401)
    event = json.loads(body)
    with get_db() as db:
>>>         db.execute("UPDATE wallets SET balance = balance + ? WHERE id = ?",
>>>                    (event["amount"], event["wallet"]))
    return "", 204
```

## Secure
```python
@app.post("/hooks/payments")
def payment_hook():
    msg_id = request.headers.get("webhook-id", "")
    sent_at = request.headers.get("webhook-timestamp", "")
    body = request.get_data()
    if not signature_ok(msg_id, sent_at, body, request.headers.get("webhook-signature", "")):
        abort(401)
+++     if abs(time.time() - int(sent_at)) > 300:
+++         abort(401)
    event = json.loads(body)
    with get_db() as db:
+++         added = db.execute("INSERT INTO webhook_events (id) VALUES (?) "
+++                            "ON CONFLICT (id) DO NOTHING", (msg_id,)).rowcount
+++         if added == 1:
            db.execute("UPDATE wallets SET balance = balance + ? WHERE id = ?",
                       (event["amount"], event["wallet"]))
    return "", 204
```

## Why
The signature check is fine, but it only proves that the provider wrote this message at some point. The handler reads the ID and the timestamp and never uses them to decide anything, so a request copied from a log adds the same amount again each time it is sent, today or next year.

## Fix
The time check refuses old copies. For the rest, `webhook_events.id` is a primary key, so the `INSERT` adds a row only for the first copy, and a duplicate gets a harmless `204`. Both statements run in one transaction (`with ... as db`), so a crash in between can't record the event without paying it. The signature covers both headers, so nobody can alter them.
