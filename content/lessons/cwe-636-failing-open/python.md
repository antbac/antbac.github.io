# CWE-636
applicability: native
context: Flask + requests (a separate service checks the one-time code)

## Vulnerable
```python
def code_is_valid(user_id, code):
    try:
        r = requests.post(MFA_URL, json={"user": user_id, "code": code}, timeout=2)
        r.raise_for_status()
        return r.json()["valid"] is True
    except requests.RequestException:
        app.logger.warning("MFA service unavailable, skipping the check")
>>>         return True

@app.post("/transfers")
@login_required
def create_transfer():
    if not code_is_valid(current_user.id, request.form["code"]):
        abort(403)
    make_transfer(current_user.id, request.form["to"], request.form["amount"])
    return "", 204
```

## Secure
```python
def code_is_valid(user_id, code):
    try:
        r = requests.post(MFA_URL, json={"user": user_id, "code": code}, timeout=2)
        r.raise_for_status()
        return r.json()["valid"] is True
    except requests.RequestException:
+++         app.logger.exception("MFA check could not be completed")
+++         abort(503)

@app.post("/transfers")
@login_required
def create_transfer():
    if not code_is_valid(current_user.id, request.form["code"]):
        abort(403)
    make_transfer(current_user.id, request.form["to"], request.form["amount"])
    return "", 204
```

## Why
`RequestException` covers far more than a broken network. It includes timeouts, a reply that isn't JSON, and every `4xx` and `5xx` answer that `raise_for_status()` turns into an exception. An attacker who sends wrong codes until the service answers `429 Too Many Requests` lands in this `except` block, and from then on any code is accepted.

## Fix
`abort(503)` raises an exception of its own, so the transfer is never reached. The customer learns that the service is unavailable, not that the code was wrong. The only way to a `True` is now a successful answer that says `"valid": true`.
