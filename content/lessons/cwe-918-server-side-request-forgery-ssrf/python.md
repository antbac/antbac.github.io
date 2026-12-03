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
