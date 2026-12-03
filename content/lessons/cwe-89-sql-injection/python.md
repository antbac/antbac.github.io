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
