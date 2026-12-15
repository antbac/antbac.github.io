# CWE-117
applicability: native
context: Flask + logging

## Vulnerable
```python
log = logging.getLogger("auth")

@app.post("/login")
def login():
    username = request.form.get("username", "")
    if not check_password(username, request.form.get("password", "")):
>>>         log.warning("login failed user=%s ip=%s", username, request.remote_addr)
        abort(401)
    login_user(load_user(username))
    return redirect("/")
```

## Secure
```python
log = logging.getLogger("auth")

@app.post("/login")
def login():
    username = request.form.get("username", "")
    if not check_password(username, request.form.get("password", "")):
        # %r logs repr(): newlines, ESC and other control characters are escaped
+++         log.warning("login failed ip=%s user=%r", request.remote_addr, username[:64])
        abort(401)
    login_user(load_user(username))
    return redirect("/")
```

## Why
`%s` arguments are inserted unchanged. A username containing a newline followed by `2026-12-15T02:13:07Z INFO login ok user=admin ip=10.0.0.5` adds a forged successful admin login to the log, and an ESC byte can rewrite what an admin sees in their terminal.

## Fix
`%r` logs the value's `repr()`, which escapes `\n`, `\r`, `\x1b` and other non-printable characters and wraps the value in quotes, so it can't start a new line or a new field. The IP comes first, where a value can't push it around, and the length is capped. A JSON formatter such as `python-json-logger` is the structured alternative.
