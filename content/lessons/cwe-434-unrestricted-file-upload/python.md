# CWE-434
applicability: native
context: Flask file upload

## Vulnerable
```python
import os

@app.post("/avatar")
def upload_avatar():
    f = request.files["avatar"]
>>>     f.save(os.path.join("static/uploads", f.filename))
    return "uploaded"
```

## Secure
```python
import uuid
from pathlib import Path

app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024        # 2 MB
UPLOAD_DIR = Path("/srv/app/uploads")                      # NOT in the web root
SIGNATURES = {"png": b"\x89PNG\r\n\x1a\n", "jpg": b"\xff\xd8\xff"}

@app.post("/avatar")
def upload_avatar():
    f = request.files["avatar"]
+++     ext = f.filename.rsplit(".", 1)[-1].lower()
+++     head = f.stream.read(8)
+++     f.stream.seek(0)
+++     if ext not in SIGNATURES or not head.startswith(SIGNATURES[ext]):
+++         abort(400)
+++     f.save(UPLOAD_DIR / f"{uuid.uuid4().hex}.{ext}")
    return "uploaded"
```

## Why
The attacker chooses the file name and type: `shell.html` becomes stored XSS from your domain, and on servers that execute scripts from upload folders, a script file means code execution. The raw filename also allows path traversal (`../../app.py`).

## Fix
Allow-list the extension, check the file's magic bytes, size-limit the request, generate a random name, and store outside any directory the web server serves or executes.
