# CWE-352
applicability: native
context: Flask + Flask-Login

## Vulnerable
```python
@app.post("/account/email")
@login_required
def change_email():
>>>     current_user.email = request.form["email"]
    db.session.commit()
    return redirect("/account")
```

## Secure
```python
from flask_wtf.csrf import CSRFProtect

+++ csrf = CSRFProtect(app)   # rejects POST/PUT/PATCH/DELETE without a valid token
+++ app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=True)

@app.post("/account/email")
@login_required
def change_email():
    current_user.email = request.form["email"]
    db.session.commit()
    return redirect("/account")

# In the template form:  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
```

## Why
Any website can contain an auto-submitting form that POSTs to `/account/email`. The victim's browser attaches the session cookie, so the server changes the email to the attacker's — the first step to an account takeover via password reset.

## Fix
`CSRFProtect` requires a secret per-session token that a foreign site can't read. `SameSite=Lax` additionally stops browsers from sending the cookie on cross-site POSTs.
