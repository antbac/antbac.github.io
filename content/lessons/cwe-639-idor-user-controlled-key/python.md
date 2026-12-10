# CWE-639
applicability: native
context: Flask + SQLAlchemy

## Vulnerable
```python
@app.get("/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
>>>     invoice = db.get_or_404(Invoice, invoice_id)
    return invoice.to_json()
```

## Secure
```python
@app.get("/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
+++     invoice = Invoice.query.filter_by(
+++         id=invoice_id, owner_id=current_user.id
+++     ).first_or_404()
    return invoice.to_json()
```

## Why
`db.get_or_404` fetches whatever invoice has that number, whoever owns it. Alice opens `/invoices/1043` (hers), edits the URL to `/invoices/1042`, and reads Bob's. A loop from 1 upwards reads everyone's. `@login_required` doesn't help: Alice *is* logged in.

## Fix
Scope the lookup to the current user. Returning 404 (rather than 403) also avoids confirming that the invoice exists.
