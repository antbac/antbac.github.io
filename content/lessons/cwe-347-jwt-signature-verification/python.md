# CWE-347
applicability: native
context: Flask + PyJWT

## Vulnerable
```python
import jwt
from flask import abort, jsonify, request

def current_user_id():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    try:
        # the API gateway already validated the token, just read the claims
>>>         claims = jwt.decode(token, options={"verify_signature": False})
    except jwt.DecodeError:
        abort(401)
    return claims["sub"]

@app.get("/api/orders")
def list_orders():
    return jsonify(Order.for_user(current_user_id()))
```

## Secure
```python
import jwt
from flask import abort, request

ISSUER = "https://login.example.com/"
JWKS = jwt.PyJWKClient(ISSUER + ".well-known/jwks.json")   # caches the key set (5 min)

def current_user_id():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    try:
+++         key = JWKS.get_signing_key_from_jwt(token).key
+++         claims = jwt.decode(token, key, algorithms=["RS256"],
+++                             issuer=ISSUER, audience="orders-api")
    except jwt.PyJWTError:
        abort(401)
    return claims["sub"]
```

## Why
`verify_signature: False` turns the JWT into a plain base64 JSON blob that anyone can write. If a request reaches this service without going through the gateway (an internal caller, a second ingress, an SSRF bug elsewhere), the attacker sends `{"sub": "1"}` with any signature and reads user 1's orders. Expiry, issuer and audience are skipped too.

## Fix
Every request is verified here, with the key fetched from the issuer's JWKS endpoint (matched by `kid`), the algorithm pinned to `RS256` and the issuer and audience checked. PyJWT also rejects expired tokens by default, but only if they carry an `exp` claim; add `options={"require": ["exp"]}` to reject tokens without one. Any failure raises a `PyJWTError` subclass and returns 401.
