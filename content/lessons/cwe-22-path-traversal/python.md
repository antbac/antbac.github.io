# CWE-22
applicability: native
context: Flask + pathlib

## Vulnerable
```python
import os
from flask import request, send_file

BASE = "/srv/app/files"

@app.get("/download")
def download():
    name = request.args["file"]
>>>     path = os.path.join(BASE, name)
>>>     return send_file(path)
```

## Secure
```python
from pathlib import Path
from flask import request, send_file, abort

BASE = Path("/srv/app/files").resolve()

@app.get("/download")
def download():
    name = request.args["file"]
+++     path = (BASE / name).resolve()
+++     if not path.is_relative_to(BASE) or not path.is_file():
+++         abort(404)
    return send_file(path)

# Or simply: return send_from_directory(BASE, name)  — rejects .. and absolute paths (doesn't check symlinks)
```

## Why
`?file=../../../etc/passwd` walks out of the base directory. Worse, `os.path.join` *discards* `BASE` entirely if `name` is absolute (`?file=/etc/passwd`).

## Fix
`resolve()` collapses `..` and symlinks into the real target path; `is_relative_to` then verifies it's still inside `BASE`. Flask's `send_from_directory` rejects `..` and absolute paths for you, but checks only the path text: it follows symlinks inside `BASE`, so keep that directory's contents trusted.
