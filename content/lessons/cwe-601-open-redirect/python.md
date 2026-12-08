# CWE-601
applicability: native
context: Flask + Flask-Login

## Vulnerable
```python
@app.post("/login")
def login():
    user = authenticate(request.form["username"], request.form["password"])
    if user is None:
        return render_template("login.html", error="Invalid credentials"), 401
    login_user(user)
>>>     return redirect(request.args.get("next", "/"))
```

## Secure
```python
def safe_next(target: str | None) -> str:
    """Return target only if it is a path on this site, otherwise '/'."""
+++     if not target or not target.startswith("/") or target.startswith(("//", "/\\")):
+++         return "/"
+++     if any(ch == "\\" or ord(ch) < 0x20 for ch in target):   # browsers drop tabs/newlines
+++         return "/"
    return target

@app.post("/login")
def login():
    user = authenticate(request.form["username"], request.form["password"])
    if user is None:
        return render_template("login.html", error="Invalid credentials"), 401
    login_user(user)
+++     return redirect(safe_next(request.args.get("next")))
```

## Why
`/login?next=https://evil.example/login` (or `?next=//evil.example`) sends the freshly logged-in user to a look-alike page on the attacker's site, straight from a link that really pointed at your domain.

## Fix
Only local paths are accepted: a single leading `/`, no `//` or `/\`, and no backslashes or control characters, which browsers would reinterpret. Everything else falls back to the home page.
