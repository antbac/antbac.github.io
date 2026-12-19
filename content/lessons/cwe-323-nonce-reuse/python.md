# CWE-323
applicability: native
context: cryptography (AESGCM) field encryption

## Vulnerable
```python
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

aead = AESGCM(bytes.fromhex(os.environ["FIELD_KEY"]))
>>> NONCE = os.urandom(12)

def encrypt_field(value: str) -> bytes:
>>>     return NONCE + aead.encrypt(NONCE, value.encode(), None)

def decrypt_field(blob: bytes) -> str:
    return aead.decrypt(blob[:12], blob[12:], None).decode()
```

## Secure
```python
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

aead = AESGCM(bytes.fromhex(os.environ["FIELD_KEY"]))

def encrypt_field(value: str) -> bytes:
+++     nonce = os.urandom(12)  # fresh for every call
+++     return nonce + aead.encrypt(nonce, value.encode(), None)

def decrypt_field(blob: bytes) -> str:
    return aead.decrypt(blob[:12], blob[12:], None).decode()
```

## Why
`NONCE` is random, but it is drawn once when the module is imported, so every field this process encrypts shares one key and one nonce. An attacker who knows a single stored value (their own email address, say) XORs it with its ciphertext to get the keystream and decrypts every other row (as far as the known value's length reaches), and can recover GCM's authentication key from two tags to forge new values.

## Fix
The nonce is now generated inside `encrypt_field`, so each call gets its own, and it is still stored in front of the ciphertext for decryption. The `cryptography` documentation's warning is literal: never reuse a nonce with a key. For very high volumes, rotate the key or switch to XChaCha20-Poly1305 with 192-bit nonces (for example via PyNaCl); `cryptography`'s own `ChaCha20Poly1305` uses a 96-bit nonce, so it has the same limit as AES-GCM.
