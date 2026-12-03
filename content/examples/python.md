---
id: python
name: Python
ext: py
order: 1
frameworks: Flask, sqlite3, subprocess, ctypes
memoryNote: Pure Python is bounds-checked and garbage-collected. Memory-corruption bugs reappear when Python talks to native memory through ctypes, cffi or C extensions — that is what these examples show.
---

<!--
  Marking lines:
    In "Vulnerable" code, prefix a line with ">>> " to mark it as the vulnerable line(s).
    In "Secure" code, prefix a line with "+++ " to highlight the fix.
  applicability: native  -> the weakness occurs directly in normal code
                 limited -> the runtime prevents the classic form; example shows where it still bites
-->

# CWE-79
applicability: native
context: Flask

## Vulnerable
```python
from flask import Flask, request

app = Flask(__name__)

@app.get("/greet")
def greet():
    name = request.args.get("name", "")
>>>     return f"<h1>Hello, {name}!</h1>"
```

## Secure
```python
from flask import Flask, request, render_template
from markupsafe import escape

app = Flask(__name__)

@app.get("/greet")
def greet():
    name = request.args.get("name", "")
+++     return f"<h1>Hello, {escape(name)}!</h1>"

# Even better: let Jinja2 auto-escape for you
@app.get("/greet2")
def greet2():
+++     return render_template("greet.html", name=request.args.get("name", ""))
```

## Why
The f-string drops `name` straight into HTML. Visiting `/greet?name=<img src=x onerror=alert(document.cookie)>` makes the browser execute the attacker's JavaScript.

## Fix
`markupsafe.escape` turns `<`, `>`, `&`, `"` and `'` into HTML entities so the payload is shown as text. Jinja2 templates (`.html` files) do this automatically — avoid `|safe` and `Markup()` on user data.

# CWE-89
applicability: native
context: sqlite3 (DB-API)

## Vulnerable
```python
import sqlite3

def find_user(conn: sqlite3.Connection, username: str):
>>>     query = f"SELECT id, email FROM users WHERE username = '{username}'"
>>>     return conn.execute(query).fetchone()
```

## Secure
```python
import sqlite3

def find_user(conn: sqlite3.Connection, username: str):
+++     return conn.execute(
+++         "SELECT id, email FROM users WHERE username = ?",
+++         (username,),
+++     ).fetchone()
```

## Why
A username of `' OR '1'='1' --` closes the string literal and rewrites the WHERE clause, returning the first user in the table (often the admin).

## Fix
The `?` placeholder sends the value separately from the SQL text, so it can never change the query's structure. With SQLAlchemy, use bound parameters (`text("... = :u")`, `{"u": username}`) or the ORM query API.

# CWE-352
applicability: native
context: Flask + Flask-Login

## Vulnerable
```python
@app.post("/account/email")
@login_required
def change_email():
>>>     current_user.email = request.form["email"]
    db.session.commit()
    return redirect("/account")
```

## Secure
```python
from flask_wtf.csrf import CSRFProtect

+++ csrf = CSRFProtect(app)   # rejects POST/PUT/PATCH/DELETE without a valid token
+++ app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=True)

@app.post("/account/email")
@login_required
def change_email():
    current_user.email = request.form["email"]
    db.session.commit()
    return redirect("/account")

# In the template form:  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
```

## Why
Any website can contain an auto-submitting form that POSTs to `/account/email`. The victim's browser attaches the session cookie, so the server changes the email to the attacker's — the first step to an account takeover via password reset.

## Fix
`CSRFProtect` requires a secret per-session token that a foreign site can't read. `SameSite=Lax` additionally stops browsers from sending the cookie on cross-site POSTs.

# CWE-862
applicability: native
context: Flask + Flask-Login

## Vulnerable
```python
@app.delete("/api/users/<int:user_id>")
@login_required
def delete_user(user_id):
>>>     User.query.filter_by(id=user_id).delete()
    db.session.commit()
    return "", 204
```

## Secure
```python
from functools import wraps

def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
+++         if not current_user.is_authenticated or current_user.role != "admin":
+++             abort(403)
        return view(*args, **kwargs)
    return wrapper

@app.delete("/api/users/<int:user_id>")
@login_required
+++ @admin_required
def delete_user(user_id):
    User.query.filter_by(id=user_id).delete()
    db.session.commit()
    return "", 204
```

## Why
`@login_required` only proves *who* you are (authentication). Any logged-in user can delete any account because nobody checks *what they're allowed to do*.

## Fix
A reusable `admin_required` decorator enforces the permission on the server. Making it a decorator keeps the check consistent and easy to audit.

# CWE-787
applicability: limited
context: ctypes (native buffer)

## Vulnerable
```python
import ctypes

record = ctypes.create_string_buffer(16)   # fixed 16-byte native buffer

def set_field(offset: int, value: bytes) -> None:
    # offset and value come from a parsed network message
>>>     ctypes.memmove(ctypes.addressof(record) + offset, value, len(value))
```

## Secure
```python
import ctypes

record = ctypes.create_string_buffer(16)

def set_field(offset: int, value: bytes) -> None:
+++     if offset < 0 or offset + len(value) > ctypes.sizeof(record):
+++         raise ValueError("field outside record")
    ctypes.memmove(ctypes.addressof(record) + offset, value, len(value))
```

## Why
`memmove` writes wherever you point it. An `offset` of 1000, or a long `value`, writes past the 16-byte buffer into unrelated process memory — Python's safety checks don't apply to raw addresses.

## Fix
Check that the whole write range `[offset, offset + len)` lies inside the buffer before touching memory. Where possible, stay in pure Python (`bytearray`, `memoryview`), which raises instead of corrupting memory.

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

# CWE-416
applicability: limited
context: ctypes + native library

## Vulnerable
```python
import ctypes

lib = ctypes.CDLL("./libparser.so")

def make_request(data: bytes) -> int:
    buf = ctypes.create_string_buffer(data)
>>>     return ctypes.addressof(buf)   # only a raw integer escapes

addr = make_request(payload)          # buf has been garbage-collected here
>>> lib.parse(ctypes.c_void_p(addr), len(payload))
```

## Secure
```python
import ctypes

lib = ctypes.CDLL("./libparser.so")

def make_request(data: bytes) -> ctypes.Array:
    return ctypes.create_string_buffer(data)

+++ buf = make_request(payload)          # keep a reference to the buffer object
+++ lib.parse(buf, len(payload))         # ctypes passes it as a pointer and keeps it alive
```

## Why
The address is just an integer; it doesn't keep the buffer alive. When the function returns, Python frees the buffer, and `lib.parse` reads memory that may already hold other data.

## Fix
Pass ctypes objects (not raw addresses) and hold a Python reference for as long as native code may use the memory.

# CWE-125
applicability: limited
context: ctypes (native read)

## Vulnerable
```python
import ctypes

def read_payload(packet: bytes) -> bytes:
    buf = ctypes.create_string_buffer(packet, len(packet))
    claimed = int.from_bytes(packet[:2], "big")   # length field from the sender
>>>     return ctypes.string_at(ctypes.addressof(buf) + 2, claimed)
```

## Secure
```python
def read_payload(packet: bytes) -> bytes:
    claimed = int.from_bytes(packet[:2], "big")
+++     if claimed > len(packet) - 2:
+++         raise ValueError("length field exceeds packet size")
+++     return packet[2:2 + claimed]   # slicing can never read out of bounds
```

## Why
The sender controls `claimed`. A 3-byte packet that claims 65,535 bytes makes `string_at` copy 64 KB of adjacent process memory — the Heartbleed pattern.

## Fix
Validate the claimed length against the bytes actually received, and prefer Python slicing, which is bounds-checked.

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

# CWE-94
applicability: native
context: Flask JSON API

## Vulnerable
```python
@app.post("/calc")
def calc():
    expr = request.json["expression"]
>>>     return {"result": eval(expr)}
```

## Secure
```python
import ast
import operator

OPS = {ast.Add: operator.add, ast.Sub: operator.sub,
       ast.Mult: operator.mul, ast.Div: operator.truediv,
       ast.USub: operator.neg}

def evaluate(node):
    if isinstance(node, ast.Expression):
        return evaluate(node.body)
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return OPS[type(node.op)](evaluate(node.left), evaluate(node.right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in OPS:
        return OPS[type(node.op)](evaluate(node.operand))
+++     raise ValueError("unsupported expression")

@app.post("/calc")
def calc():
    expr = request.json["expression"]
    if len(expr) > 200:
        abort(400)
+++     return {"result": evaluate(ast.parse(expr, mode="eval"))}
```

## Why
`eval` runs any Python expression: `__import__('os').system('id')` executes a command on the server.

## Fix
Parse the input into a syntax tree and evaluate only the node types you allow (numbers and four operators). Anything else — names, calls, attributes — is rejected.

# CWE-120
applicability: limited
context: ctypes

## Vulnerable
```python
import ctypes

name_buf = ctypes.create_string_buffer(32)

def set_name(name: bytes) -> None:
>>>     ctypes.memmove(name_buf, name, len(name))
```

## Secure
```python
import ctypes

name_buf = ctypes.create_string_buffer(32)

def set_name(name: bytes) -> None:
+++     if len(name) >= ctypes.sizeof(name_buf):     # leave room for the NUL
+++         raise ValueError("name too long")
+++     name_buf.value = name    # ctypes also checks the size here
```

## Why
`memmove` copies `len(name)` bytes no matter how big the destination is. A 100-byte name overflows the 32-byte buffer.

## Fix
Compare the input length to the destination size before copying. Assigning to `.value` uses ctypes' own size check, which raises `ValueError` instead of overflowing.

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

# CWE-476
applicability: native
context: Flask + SQLAlchemy

## Vulnerable
```python
@app.get("/users/<int:user_id>/city")
def user_city(user_id):
    user = db.session.get(User, user_id)       # returns None if not found
>>>     return {"city": user.address.city}
```

## Secure
```python
@app.get("/users/<int:user_id>/city")
def user_city(user_id):
    user = db.session.get(User, user_id)
+++     if user is None or user.address is None:
+++         abort(404)
    return {"city": user.address.city}
```

## Why
For an unknown ID, `user` is `None`, and `None.address` raises `AttributeError` — a 500 error for every request an attacker sends. Python's equivalent of a NULL dereference.

## Fix
Check optional values before use and return a proper 404. Type hints (`User | None`) plus mypy catch these at development time.

# CWE-121
applicability: limited
context: Recursive JSON processing

## Vulnerable
```python
def depth(node: dict) -> int:
    # node comes from user-supplied JSON
>>>     return 1 + max((depth(c) for c in node.get("children", [])), default=0)
```

## Secure
```python
MAX_DEPTH = 64

def depth(root: dict) -> int:
    best, stack = 0, [(root, 1)]
    while stack:                                  # explicit stack, no recursion
        node, d = stack.pop()
+++         if d > MAX_DEPTH:
+++             raise ValueError("document nested too deeply")
        best = max(best, d)
        stack.extend((c, d + 1) for c in node.get("children", []))
    return best
```

## Why
Python has no stack buffers to smash, but the call stack is still finite. A document nested a few thousand levels deep triggers `RecursionError` and crashes the request — a denial of service (closely related to CWE-674, uncontrolled recursion).

## Fix
Process attacker-shaped structures iteratively with an explicit, bounded stack, and reject inputs deeper than any legitimate document.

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

# CWE-122
applicability: limited
context: ctypes (heap allocation)

## Vulnerable
```python
import ctypes

def to_c_string(data: bytes) -> ctypes.Array:
>>>     buf = ctypes.create_string_buffer(len(data))          # no room for NUL
>>>     ctypes.memmove(buf, data + b"\x00", len(data) + 1)    # writes 1 byte too many
    return buf
```

## Secure
```python
import ctypes

def to_c_string(data: bytes) -> ctypes.Array:
+++     return ctypes.create_string_buffer(data)   # allocates len(data) + 1 and adds NUL
```

## Why
The allocation is one byte short of what's copied into it — a classic off-by-one heap overflow that corrupts allocator metadata or the next object.

## Fix
Let ctypes size the buffer from the data itself, or compute sizes explicitly including the terminator and check them before `memmove`.

# CWE-863
applicability: native
context: Flask

## Vulnerable
```python
@app.post("/admin/promote")
@login_required
def promote():
>>>     if request.cookies.get("role") != "admin":
        abort(403)
    user = db.get_or_404(User, request.form["user_id"])
    user.role = "admin"
    db.session.commit()
    return "", 204
```

## Secure
```python
@app.post("/admin/promote")
@login_required
def promote():
+++     if current_user.role != "admin":      # role loaded from the database
        abort(403)
    user = db.get_or_404(User, request.form["user_id"])
    user.role = "admin"
    db.session.commit()
    return "", 204
```

## Why
There *is* a check — but it trusts a cookie the client can set to anything. `Cookie: role=admin` grants admin rights.

## Fix
Make authorization decisions from server-side state (the user record tied to the authenticated session), never from client-supplied values.

# CWE-20
applicability: native
context: Flask

## Vulnerable
```python
@app.post("/cart/add")
@login_required
def add_to_cart():
    product = db.get_or_404(Product, request.form["product_id"])
>>>     qty = int(request.form["quantity"])
    cart.add(product, qty, total=product.price * qty)
    return redirect("/cart")
```

## Secure
```python
@app.post("/cart/add")
@login_required
def add_to_cart():
    product = db.get_or_404(Product, request.form["product_id"])
    try:
        qty = int(request.form["quantity"])
    except (KeyError, ValueError):
        abort(400)
+++     if not 1 <= qty <= 100:
+++         abort(400)
    cart.add(product, qty, total=product.price * qty)
    return redirect("/cart")
```

## Why
`quantity=-5` passes `int()` and produces a negative total, which can credit the attacker's account or cancel out other items.

## Fix
Validate type *and* business-rule ranges on the server. Libraries such as pydantic or marshmallow make these constraints declarative.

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

# CWE-200
applicability: native
context: Flask

## Vulnerable
```python
import traceback

@app.errorhandler(Exception)
def handle_error(e):
>>>     return {"error": str(e), "trace": traceback.format_exc()}, 500

@app.get("/api/me")
@login_required
def me():
>>>     return current_user.to_dict()   # includes password_hash, mfa_secret, ...
```

## Secure
```python
import logging
import uuid

@app.errorhandler(Exception)
def handle_error(e):
    ref = uuid.uuid4().hex[:8]
    logging.exception("unhandled error %s", ref)               # details stay in logs
+++     return {"error": "Internal error", "ref": ref}, 500

@app.get("/api/me")
@login_required
def me():
+++     return {"id": current_user.id, "name": current_user.name,
+++             "email": current_user.email}                      # explicit fields
```

## Why
Stack traces reveal file paths, library versions and code; serializing the whole user object leaks password hashes and MFA secrets to anyone who calls the API.

## Fix
Send generic errors with a reference ID and log details server-side. Build responses from an explicit list of fields (or a schema such as marshmallow/pydantic).

# CWE-306
applicability: native
context: Flask

## Vulnerable
```python
@app.post("/internal/reset-config")
def reset_config():
>>>     config.reset_to_defaults()
    return "ok"
```

## Secure
```python
import hmac
import os
from functools import wraps

ADMIN_TOKEN = os.environ["ADMIN_TOKEN"]

def require_admin_token(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
+++         if not hmac.compare_digest(token.encode(), ADMIN_TOKEN.encode()):
+++             abort(401)
        return view(*args, **kwargs)
    return wrapper

@app.post("/internal/reset-config")
+++ @require_admin_token
def reset_config():
    config.reset_to_defaults()
    return "ok"
```

## Why
Nothing checks who is calling. "Internal" in the URL is not a security boundary — anyone who discovers the path can reset the configuration.

## Fix
Require authentication on every critical function. `hmac.compare_digest` compares tokens in constant time to avoid timing leaks.

# CWE-918
applicability: native
context: Flask + requests

## Vulnerable
```python
import requests

@app.post("/preview")
def preview():
    url = request.json["url"]
>>>     resp = requests.get(url, timeout=5)
    return {"title": extract_title(resp.text)}
```

## Secure
```python
import ipaddress
import socket
from urllib.parse import urlparse

import requests

def is_public_url(url: str) -> bool:
    parts = urlparse(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    for *_, sockaddr in socket.getaddrinfo(parts.hostname, parts.port or 443):
+++         if not ipaddress.ip_address(sockaddr[0]).is_global:
+++             return False                 # private, loopback, link-local (169.254.x.x)...
    return True

@app.post("/preview")
def preview():
    url = request.json["url"]
+++     if not is_public_url(url):
+++         abort(400)
+++     resp = requests.get(url, timeout=5, allow_redirects=False)
    return {"title": extract_title(resp.text)}
```

## Why
`url=http://169.254.169.254/latest/meta-data/iam/security-credentials/` makes the server fetch cloud credentials; `http://localhost:6379/` reaches internal services.

## Fix
Resolve the host and block non-public addresses, and don't follow redirects to unchecked locations. For full protection against DNS rebinding, connect to the IP you validated (or route through an egress proxy that enforces the policy).

# CWE-77
applicability: native
context: subprocess (argument injection)

## Vulnerable
```python
import subprocess
import tempfile

@app.post("/import")
def import_repo():
    repo = request.json["repo_url"]
    dest = tempfile.mkdtemp()
>>>     subprocess.run(["git", "clone", repo, dest], check=True)
    return {"status": "imported"}
```

## Secure
```python
import re
import subprocess
import tempfile

REPO_URL = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+(\.git)?")

@app.post("/import")
def import_repo():
    repo = request.json["repo_url"]
+++     if not REPO_URL.fullmatch(repo):
+++         abort(400)
    dest = tempfile.mkdtemp()
+++     subprocess.run(["git", "clone", "--", repo, dest], check=True, timeout=120)
    return {"status": "imported"}
```

## Why
No shell is involved, yet `repo_url = "--upload-pack=touch /tmp/pwned"` is parsed by git as an *option*, which makes git run a command. That's argument injection — a form of CWE-77.

## Fix
Validate the value against a strict format (https URL on an allowed host) and put `--` before user data so git treats it as a positional argument.

# CWE-639
applicability: native
context: Flask + SQLAlchemy

## Vulnerable
```python
@app.get("/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
>>>     invoice = db.get_or_404(Invoice, invoice_id)
    return invoice.to_json()
```

## Secure
```python
@app.get("/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
+++     invoice = Invoice.query.filter_by(
+++         id=invoice_id, owner_id=current_user.id
+++     ).first_or_404()
    return invoice.to_json()
```

## Why
Logged-in users can read *anyone's* invoice by changing the number in the URL: `/invoices/1042`, `/invoices/1043`, ...

## Fix
Scope the lookup to the current user. Returning 404 (rather than 403) also avoids confirming that the invoice exists.

# CWE-770
applicability: native
context: Flask

## Vulnerable
```python
@app.get("/api/items")
def list_items():
>>>     limit = int(request.args.get("limit", 50))
    items = Item.query.limit(limit).all()
    return [i.to_json() for i in items]
```

## Secure
```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(get_remote_address, app=app)
MAX_PAGE = 100

@app.get("/api/items")
+++ @limiter.limit("60/minute")
def list_items():
+++     limit = max(1, min(request.args.get("limit", 50, type=int), MAX_PAGE))
    offset = max(0, request.args.get("offset", 0, type=int))
    items = Item.query.order_by(Item.id).offset(offset).limit(limit).all()
    return [i.to_json() for i in items]
```

## Why
`?limit=100000000` makes the server load and serialize the whole table into memory. A few parallel requests exhaust RAM or the database.

## Fix
Clamp page sizes, paginate, and rate-limit clients. Also cap request body size (`MAX_CONTENT_LENGTH`) and use timeouts.

# CWE-798
applicability: native
context: Flask, psycopg

## Vulnerable
```python
import psycopg
from flask import Flask

app = Flask(__name__)
>>> app.config["SECRET_KEY"] = "s3ssion-k3y-2019"

def get_db():
    return psycopg.connect(
        host="db.internal.example",
        user="orders_app",
>>>         password="Sup3rS3cret!",
    )
```

## Secure
```python
import os
import psycopg
from flask import Flask

app = Flask(__name__)
+++ app.config["SECRET_KEY"] = os.environ["FLASK_SECRET_KEY"]   # KeyError at startup if unset

def get_db():
    return psycopg.connect(
        host=os.environ["DB_HOST"],
        user=os.environ["DB_USER"],
+++         password=os.environ["DB_PASSWORD"],               # injected from a secrets manager
    )
```

## Why
Both secrets ship with the code: everyone with repo access (and anyone who ever sees a copy of it) can log in to the database as `orders_app`, and the Flask `SECRET_KEY` lets them sign their own session cookies, for example `{"user_id": 1}` for the admin.

## Fix
The values come from the environment, populated at deploy time from a secrets manager, so the repo holds no secret and rotating one doesn't need a code change. `os.environ[...]` (not `.get(..., "default")`) makes the app refuse to start when a secret is missing instead of silently using a weak one.

# CWE-915
applicability: native
context: Flask + SQLAlchemy

## Vulnerable
```python
@app.patch("/api/me")
@login_required
def update_profile():
    data = request.get_json()
>>>     for field, value in data.items():
>>>         setattr(current_user, field, value)
    db.session.commit()
    return current_user.to_json()
```

## Secure
```python
EDITABLE = {"display_name", "bio", "avatar_url"}

@app.patch("/api/me")
@login_required
def update_profile():
    data = request.get_json()
+++     unknown = data.keys() - EDITABLE
+++     if unknown:
+++         abort(400, f"Fields not allowed: {', '.join(sorted(unknown))}")
+++     for field in EDITABLE & data.keys():
        setattr(current_user, field, data[field])
    db.session.commit()
    return current_user.to_json()
```

## Why
The loop copies every key in the JSON body onto the `User` model, so `{"bio": "hi", "is_admin": true}` makes the caller an admin. `email_verified`, `plan` or `password_hash` can be set the same way. The form only ever sent `display_name` and `bio`, which is why the bug survives manual testing.

## Fix
Only the fields in `EDITABLE` can be written, and anything else is rejected with a 400, so probing shows up in logs. A schema library (Pydantic with `extra="forbid"`, or Marshmallow) does the same job and also checks types.
