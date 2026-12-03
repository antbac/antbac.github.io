# CWE-915
applicability: native
context: Flask + SQLAlchemy

## Vulnerable
```python
@app.patch("/api/me")
@login_required
def update_profile():
    data = request.get_json()
>>>     for field, value in data.items():
>>>         setattr(current_user, field, value)
    db.session.commit()
    return current_user.to_json()
```

## Secure
```python
EDITABLE = {"display_name", "bio", "avatar_url"}

@app.patch("/api/me")
@login_required
def update_profile():
    data = request.get_json()
+++     unknown = data.keys() - EDITABLE
+++     if unknown:
+++         abort(400, f"Fields not allowed: {', '.join(sorted(unknown))}")
+++     for field in EDITABLE & data.keys():
        setattr(current_user, field, data[field])
    db.session.commit()
    return current_user.to_json()
```

## Why
The loop copies every key in the JSON body onto the `User` model, so `{"bio": "hi", "is_admin": true}` makes the caller an admin. `email_verified`, `plan` or `password_hash` can be set the same way. The form only ever sent `display_name` and `bio`, which is why the bug survives manual testing.

## Fix
Only the fields in `EDITABLE` can be written, and anything else is rejected with a 400, so probing shows up in logs. A schema library (Pydantic with `extra="forbid"`, or Marshmallow) does the same job and also checks types.
