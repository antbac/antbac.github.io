# CWE-78
applicability: native
context: Flask + subprocess

## Vulnerable
```python
import subprocess

@app.get("/ping")
def ping():
    host = request.args["host"]
>>>     out = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return out
```

## Secure
```python
import re
import subprocess

HOSTNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")

@app.get("/ping")
def ping():
    host = request.args["host"]
+++     if not HOSTNAME.fullmatch(host):
+++         abort(400)
+++     out = subprocess.check_output(["ping", "-c", "1", "--", host], timeout=5)
    return out
```

## Why
With `shell=True`, `host=8.8.8.8; cat /etc/passwd` runs two commands. Shell metacharacters (`;`, `&&`, `|`, `$( )`, backticks) all work.

## Fix
An argument list without a shell passes `host` as one literal argument. The allow-list regex (which also forbids a leading `-`) and the `--` marker stop option injection.
