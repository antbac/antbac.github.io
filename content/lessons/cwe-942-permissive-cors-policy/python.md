# CWE-942
applicability: native
context: Flask + Flask-Login

## Vulnerable
```python
@app.after_request
def add_cors_headers(resp):
    origin = request.headers.get("Origin")
    if origin:
>>>         resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp

@app.get("/api/me")
@login_required
def me():
    return jsonify(email=current_user.email, api_key=current_user.api_key)
```

## Secure
```python
from flask_cors import CORS

+++ CORS(app,
+++      origins=["https://app.example.com"],   # exact origins, nothing else
+++      supports_credentials=True)              # sends Allow-Credentials: true

@app.get("/api/me")
@login_required
def me():
    return jsonify(email=current_user.email, api_key=current_user.api_key)
```

## Why
The hook copies whatever `Origin` the request had into `Access-Control-Allow-Origin` and allows credentials. Any website the user visits can `fetch("/api/me", {credentials: "include"})` and read the email and API key.

## Fix
`flask-cors` with an explicit list only answers with the CORS headers when the origin is exactly one of the listed ones, so other sites' scripts can't read the response.
