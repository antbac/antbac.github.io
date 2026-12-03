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
