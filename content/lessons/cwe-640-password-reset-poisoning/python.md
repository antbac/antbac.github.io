# CWE-640
applicability: native
context: Flask

## Vulnerable
```python
@app.post("/forgot-password")
def forgot_password():
    user = User.query.filter_by(email=request.form["email"]).first()
    if user:
        token = issue_reset_token(user)  # secrets.token_urlsafe(32), single-use, 30 min
>>>         link = url_for("reset_password", token=token, _external=True)
        send_mail(user.email, "Reset your password", f"Open {link} to choose a new password.")
    flash("If that address has an account, we've sent it a reset link.")
    return redirect(url_for("login"))
```

## Secure
```python
PUBLIC_BASE_URL = app.config["PUBLIC_BASE_URL"]  # "https://shop.example", from deployment config

@app.post("/forgot-password")
def forgot_password():
    user = User.query.filter_by(email=request.form["email"]).first()
    if user:
        token = issue_reset_token(user)  # secrets.token_urlsafe(32), single-use, 30 min
+++         path = url_for("reset_password", token=token)  # relative: no host
+++         link = PUBLIC_BASE_URL + path
        send_mail(user.email, "Reset your password", f"Open {link} to choose a new password.")
    flash("If that address has an account, we've sent it a reset link.")
    return redirect(url_for("login"))
```

## Why
`url_for(..., _external=True)` takes the scheme and host from the current request, so a request sent with `Host: evil.example` makes the real email point at the attacker's server, and the token lands in their log as soon as the link is opened.

## Fix
Only the path comes from `url_for`; the host comes from configuration the client can't touch. Also validate the incoming `Host` at the proxy, so other absolute URLs the app builds can't be poisoned either.
