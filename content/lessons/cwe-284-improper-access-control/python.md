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
`X-Forwarded-For` is just a request header the client writes, so `curl -H "X-Forwarded-For: 127.0.0.1" https://app.example/admin/metrics` walks straight in: access is decided by a value the attacker chooses. (Leaving `app.run(debug=True)` reachable in production is the same weakness with bigger consequences: the Werkzeug debugger's console runs any Python you type.)

## Fix
Protect sensitive endpoints with real authentication and role checks. Network-level restrictions are a bonus, not the control.
