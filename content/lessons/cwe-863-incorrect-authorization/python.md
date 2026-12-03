# CWE-863
applicability: native
context: Flask

## Vulnerable
```python
@app.post("/admin/promote")
@login_required
def promote():
>>>     if request.cookies.get("role") != "admin":
        abort(403)
    user = db.get_or_404(User, request.form["user_id"])
    user.role = "admin"
    db.session.commit()
    return "", 204
```

## Secure
```python
@app.post("/admin/promote")
@login_required
def promote():
+++     if current_user.role != "admin":      # role loaded from the database
        abort(403)
    user = db.get_or_404(User, request.form["user_id"])
    user.role = "admin"
    db.session.commit()
    return "", 204
```

## Why
There *is* a check — but it trusts a cookie the client can set to anything. `Cookie: role=admin` grants admin rights.

## Fix
Make authorization decisions from server-side state (the user record tied to the authenticated session), never from client-supplied values.
