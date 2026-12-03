# CWE-284
applicability: native
context: Flask

## Vulnerable
```python
@app.get("/admin/metrics")
def metrics():
>>>     client = request.headers.get("X-Forwarded-For", request.remote_addr)
>>>     if client != "127.0.0.1":
        abort(403)
    return collect_metrics()
```

## Secure
```python
@app.get("/admin/metrics")
@login_required
def metrics():
+++     if not current_user.has_role("ops"):
+++         abort(403)
    return collect_metrics()

# If you run behind a proxy, use werkzeug's ProxyFix with the exact number of trusted hops.
```

## Why
`X-Forwarded-For` is just a request header — anyone can send `X-Forwarded-For: 127.0.0.1`. Access is controlled by a value the attacker chooses. (Leaving `app.run(debug=True)` on in production is the same weakness: it exposes an interactive console.)

## Fix
Protect sensitive endpoints with real authentication and role checks. Network-level restrictions are a bonus, not the control.
