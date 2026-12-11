# CWE-306
applicability: native
context: Flask

## Vulnerable
```python
@app.post("/internal/reset-config")
def reset_config():
>>>     config.reset_to_defaults()
    return "ok"
```

## Secure
```python
import hmac
import os
from functools import wraps

ADMIN_TOKEN = os.environ["ADMIN_TOKEN"]

def require_admin_token(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
+++         if not hmac.compare_digest(token.encode(), ADMIN_TOKEN.encode()):
+++             abort(401)
        return view(*args, **kwargs)
    return wrapper

@app.post("/internal/reset-config")
+++ @require_admin_token
def reset_config():
    config.reset_to_defaults()
    return "ok"
```

## Why
Nothing checks who is calling. "Internal" in the URL is a label, not a lock: anyone who finds the path sends `curl -X POST https://shop.example.com/internal/reset-config` with no cookie or token, and the server resets the configuration and answers `ok`.

## Fix
Require authentication on every critical function. `hmac.compare_digest` compares tokens in constant time to avoid timing leaks.
