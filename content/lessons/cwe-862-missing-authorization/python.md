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
`@login_required` only proves *who* you are (authentication). Any logged-in user can delete any account because nobody checks *what they're allowed to do*.

## Fix
A reusable `admin_required` decorator enforces the permission on the server. Making it a decorator keeps the check consistent and easy to audit.
