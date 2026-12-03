# CWE-476
applicability: native
context: Flask + SQLAlchemy

## Vulnerable
```python
@app.get("/users/<int:user_id>/city")
def user_city(user_id):
    user = db.session.get(User, user_id)       # returns None if not found
>>>     return {"city": user.address.city}
```

## Secure
```python
@app.get("/users/<int:user_id>/city")
def user_city(user_id):
    user = db.session.get(User, user_id)
+++     if user is None or user.address is None:
+++         abort(404)
    return {"city": user.address.city}
```

## Why
For an unknown ID, `user` is `None`, and `None.address` raises `AttributeError` — a 500 error for every request an attacker sends. Python's equivalent of a NULL dereference.

## Fix
Check optional values before use and return a proper 404. Type hints (`User | None`) plus mypy catch these at development time.
