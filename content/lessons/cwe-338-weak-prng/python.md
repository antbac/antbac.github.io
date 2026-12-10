# CWE-338
applicability: native
context: Flask password reset

## Vulnerable
```python
import random
import string
from datetime import datetime, timedelta, timezone

ALPHABET = string.ascii_letters + string.digits

def create_reset_token(db, user_id: int) -> str:
>>>     token = "".join(random.choice(ALPHABET) for _ in range(32))
    expires = datetime.now(timezone.utc) + timedelta(minutes=30)
    db.execute("INSERT INTO resets (user_id, token, expires) VALUES (?, ?, ?)",
               (user_id, token, expires))
    return token
```

## Secure
```python
import hashlib
+++ import secrets
from datetime import datetime, timedelta, timezone

def create_reset_token(db, user_id: int) -> str:
+++     token = secrets.token_urlsafe(32)   # 256 bits from the OS CSPRNG
    expires = datetime.now(timezone.utc) + timedelta(minutes=30)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    db.execute("INSERT INTO resets (user_id, token_hash, expires) VALUES (?, ?, ?)",
               (user_id, token_hash, expires))
    return token
```

## Why
The `random` module is a Mersenne Twister, and its documentation says it should not be used for security purposes. 624 consecutive 32-bit outputs reveal its entire state; `random.choice` exposes only a few bits of each output, so the attacker needs more tokens, but published tools recover the state from such partial outputs too. An attacker who requests resets for their own account can collect enough output, rebuild the generator and compute the token emailed to the victim next.

## Fix
`secrets.token_urlsafe` reads from the operating system's CSPRNG, so earlier tokens say nothing about later ones. Storing only a SHA-256 of the token means a database leak doesn't hand out live reset links either.
