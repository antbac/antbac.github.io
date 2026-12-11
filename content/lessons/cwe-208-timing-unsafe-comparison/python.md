# CWE-208
applicability: native
context: Flask webhook receiver (HMAC-signed payloads)

## Vulnerable
```python
import hashlib, hmac, os
from flask import Flask, abort, request

app = Flask(__name__)
SECRET = os.environ["WEBHOOK_SECRET"].encode()

@app.post("/hooks/github")
def github_hook():
    expected = "sha256=" + hmac.new(SECRET, request.get_data(), hashlib.sha256).hexdigest()
    received = request.headers.get("X-Hub-Signature-256", "")
>>>     if received != expected:
        abort(401)
    trigger_deploy(request.get_json())
    return "", 204
```

## Secure
```python
import hashlib, hmac, os
from flask import Flask, abort, request

app = Flask(__name__)
SECRET = os.environ["WEBHOOK_SECRET"].encode()

@app.post("/hooks/github")
def github_hook():
    expected = b"sha256=" + hmac.new(SECRET, request.get_data(), hashlib.sha256).hexdigest().encode()
    received = request.headers.get("X-Hub-Signature-256", "").encode()
+++     if not hmac.compare_digest(received, expected):
        abort(401)
    trigger_deploy(request.get_json())
    return "", 204
```

## Why
The HMAC is computed correctly, but `!=` on strings stops at the first differing character. By sending a fixed body with many signature guesses and timing the 401s, an attacker can learn the valid signature for *their* payload one hex digit at a time, and forge a deploy without ever knowing the secret.

## Fix
`hmac.compare_digest` takes the same time wherever the first difference is. Comparing `bytes` also avoids the `TypeError` it raises for `str` values containing non-ASCII characters, which a hostile header could otherwise trigger.
