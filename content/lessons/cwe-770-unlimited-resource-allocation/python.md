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
