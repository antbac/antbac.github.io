# CWE-524
applicability: native
context: Flask + Flask-Caching (login_required and current_user from Flask-Login)

## Vulnerable
```python
@app.get("/account/invoices")
@login_required
>>> @cache.cached(timeout=300)
def invoices():
    rows = db.execute(
        "SELECT number, amount, address FROM invoices WHERE user_id = ?",
        (current_user.id,)).fetchall()
    return render_template("invoices.html", invoices=rows)
```

## Secure
```python
+++ @cache.memoize(timeout=300)
+++ def load_invoices(user_id):
    rows = db.execute(
        "SELECT number, amount, address FROM invoices WHERE user_id = ?",
        (user_id,)).fetchall()
    return [dict(row) for row in rows]

@app.get("/account/invoices")
@login_required
def invoices():
+++     page = render_template("invoices.html", invoices=load_invoices(current_user.id))
+++     return page, {"Cache-Control": "private, no-store"}
```

## Why
`cache.cached` stores the finished page under the request path by default, and the path is `/account/invoices` for everybody. The first customer to open it fills the cache, and for the next five minutes every other logged-in customer gets that customer's invoices and address. The query itself is correct; it just doesn't run.

## Fix
`memoize` builds the key from the function's arguments, so each `user_id` has its own entry. The ID comes from the session, so nobody can ask for another user's entry. The header tells browsers, proxies and CDNs not to keep the finished page.
