# CWE-502
applicability: native
context: Flask + pickle

## Vulnerable
```python
import base64
import pickle

@app.post("/session/restore")
def restore():
>>>     state = pickle.loads(base64.b64decode(request.form["state"]))
    return render_template("app.html", theme=state["theme"])
```

## Secure
```python
from itsdangerous import URLSafeSerializer, BadSignature

signer = URLSafeSerializer(app.secret_key, salt="ui-state")

@app.post("/session/restore")
def restore():
    try:
+++         state = signer.loads(request.form["state"])   # JSON + HMAC check
    except BadSignature:
        abort(400)
+++     theme = state.get("theme") if state.get("theme") in ("light", "dark") else "light"
    return render_template("app.html", theme=theme)
```

## Why
A pickle stream can instruct `pickle.loads` to call any importable function with chosen arguments (attackers build these payloads with `__reduce__`). A crafted payload runs `os.system(...)` the moment it is deserialized — before your code even looks at it.

## Fix
Use a data-only format (JSON) and sign what you hand to clients so it can't be tampered with. Still validate the values you read back.
