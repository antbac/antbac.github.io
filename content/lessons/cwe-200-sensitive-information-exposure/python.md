# CWE-200
applicability: native
context: Flask

## Vulnerable
```python
import traceback

@app.errorhandler(Exception)
def handle_error(e):
>>>     return {"error": str(e), "trace": traceback.format_exc()}, 500

@app.get("/api/me")
@login_required
def me():
>>>     return current_user.to_dict()   # includes password_hash, mfa_secret, ...
```

## Secure
```python
import logging
import uuid

@app.errorhandler(Exception)
def handle_error(e):
    ref = uuid.uuid4().hex[:8]
    logging.exception("unhandled error %s", ref)               # details stay in logs
+++     return {"error": "Internal error", "ref": ref}, 500

@app.get("/api/me")
@login_required
def me():
+++     return {"id": current_user.id, "name": current_user.name,
+++             "email": current_user.email}                      # explicit fields
```

## Why
Stack traces reveal file paths, library versions and code; serializing the whole user object leaks password hashes and MFA secrets to anyone who calls the API.

## Fix
Send generic errors with a reference ID and log details server-side. Build responses from an explicit list of fields (or a schema such as marshmallow/pydantic).
