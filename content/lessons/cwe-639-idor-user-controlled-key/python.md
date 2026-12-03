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
Logged-in users can read *anyone's* invoice by changing the number in the URL: `/invoices/1042`, `/invoices/1043`, ...

## Fix
Scope the lookup to the current user. Returning 404 (rather than 403) also avoids confirming that the invoice exists.
