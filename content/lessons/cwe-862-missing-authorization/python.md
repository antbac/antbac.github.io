# CWE-862
applicability: native
context: Flask + Flask-Login

## Vulnerable
```python
@app.delete("/api/users/<int:user_id>")
@login_required
def delete_user(user_id):
>>>     User.query.filter_by(id=user_id).delete()
    db.session.commit()
    return "", 204
```

## Secure
```python
from functools import wraps

def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
+++         if not current_user.is_authenticated or current_user.role != "admin":
+++             abort(403)
        return view(*args, **kwargs)
    return wrapper

@app.delete("/api/users/<int:user_id>")
@login_required
+++ @admin_required
def delete_user(user_id):
    User.query.filter_by(id=user_id).delete()
    db.session.commit()
    return "", 204
```

## Why
`@login_required` only proves *who* you are (authentication). It never asks *what you're allowed to do*. A regular user who sends `DELETE /api/users/1` (say, with `curl` and their own session cookie) deletes the first account, which is often the founder's admin account.

## Fix
A reusable `admin_required` decorator enforces the permission on the server. Making it a decorator keeps the check consistent and easy to audit.
