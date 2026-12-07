# CWE-916
applicability: native
context: Flask + argon2-cffi

## Vulnerable
```python
import hashlib

def register(db, email: str, password: str) -> None:
>>>     pw_hash = hashlib.sha256(password.encode()).hexdigest()
    db.execute("INSERT INTO users (email, pw_hash) VALUES (?, ?)", (email, pw_hash))

def check_login(db, email: str, password: str) -> bool:
    row = db.execute("SELECT pw_hash FROM users WHERE email = ?", (email,)).fetchone()
>>>     return row is not None and row[0] == hashlib.sha256(password.encode()).hexdigest()
```

## Secure
```python
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

+++ ph = PasswordHasher()  # Argon2id, random salt, parameters stored in the hash

def register(db, email: str, password: str) -> None:
+++     db.execute("INSERT INTO users (email, pw_hash) VALUES (?, ?)", (email, ph.hash(password)))

def check_login(db, email: str, password: str) -> bool:
    row = db.execute("SELECT pw_hash FROM users WHERE email = ?", (email,)).fetchone()
    if row is None:
        return False
    try:
+++         ph.verify(row[0], password)
    except VerifyMismatchError:
        return False
+++     if ph.check_needs_rehash(row[0]):
        db.execute("UPDATE users SET pw_hash = ? WHERE email = ?", (ph.hash(password), email))
    return True
```

## Why
Unsalted SHA-256 is one fast operation per guess and identical passwords give identical hashes. Once the `users` table leaks, a GPU tests billions of candidates per second and most passwords are recovered quickly.

## Fix
`argon2-cffi`'s `PasswordHasher` uses Argon2id with a random salt and memory-hard defaults, stores everything in one string, and verifies in constant time. `check_needs_rehash` upgrades old hashes when you raise the parameters.
