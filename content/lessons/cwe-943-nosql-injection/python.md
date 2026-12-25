# CWE-943
applicability: native
context: Flask + PyMongo

## Vulnerable
```python
@app.post("/reset-password")
def reset_password():
    data = request.get_json()
>>>     user = db.users.find_one({"reset_token": data.get("token")})
    if user is None:
        abort(400, "Invalid or expired token")
    db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"password_hash": hash_password(data["new_password"])},
         "$unset": {"reset_token": ""}},
    )
    return "", 204
```

## Secure
```python
@app.post("/reset-password")
def reset_password():
    data = request.get_json()
+++     token, new_password = data.get("token"), data.get("new_password")
+++     if not isinstance(token, str) or not token or not isinstance(new_password, str):
+++         abort(400)
    user = db.users.find_one({"reset_token": token})
    if user is None:
        abort(400, "Invalid or expired token")
    db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"password_hash": hash_password(new_password)},
         "$unset": {"reset_token": ""}},
    )
    return "", 204
```

## Why
`get_json()` turns `{"token": {"$ne": null}}` into a Python dict, and PyMongo sends it as an operator, so the lookup matches whichever user has *any* pending token. A missing `token` is just as bad: `{"reset_token": None}` matches every user who has no token at all.

## Fix
Only a non-empty `str` gets near the query; dicts, lists, numbers and `None` are rejected with 400. A pydantic or marshmallow schema with `token: str` does the same check for every field at once.
