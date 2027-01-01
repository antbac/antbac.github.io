# CWE-494
applicability: native
context: self-updating desktop app, requests + cryptography (Ed25519)

## Vulnerable
```python
BASE = "https://updates.example.com/app"

def update(current: tuple[int, ...]) -> None:
    info = requests.get(f"{BASE}/latest.json", timeout=10).json()
    if tuple(info["version"]) <= current:
        return
    package = requests.get(f"{BASE}/{info['file']}", timeout=60).content
>>>     if hashlib.sha256(package).hexdigest() != info["sha256"]:
        raise RuntimeError("Download is damaged")
    install(package)
```

## Secure
```python
BASE = "https://updates.example.com/app"
+++ RELEASE_KEY = Ed25519PublicKey.from_public_bytes(bytes.fromhex(RELEASE_KEY_HEX))

def update(current: tuple[int, ...]) -> None:
+++     raw = requests.get(f"{BASE}/latest.json", timeout=10).content
+++     signature = requests.get(f"{BASE}/latest.json.sig", timeout=10).content
+++     RELEASE_KEY.verify(signature, raw)   # raises InvalidSignature
+++     info = json.loads(raw)
    if tuple(info["version"]) <= current:
        return
    package = requests.get(f"{BASE}/{info['file']}", timeout=60).content
    if hashlib.sha256(package).hexdigest() != info["sha256"]:
        raise RuntimeError("Download is damaged")
    install(package)
```

## Why
There is a check, and it looks strict. But the expected hash comes from `latest.json`, on the same server as the package. Whoever can replace the package can also write its hash into `latest.json`, and then everything matches. This check finds damaged downloads, not malicious ones.

## Fix
The app ships with the public half of the release key, and `verify` raises an exception unless `latest.json` was signed with the private half, which is never on the update server. Now the hash can be trusted, and through it the package. The version number is inside the signed file too, so an attacker can't pass off an old release as a new one. Note the order: the signature is checked on the raw bytes, before the JSON is parsed.
