# CWE-295
applicability: native
context: requests

## Vulnerable
```python
import requests

BILLING_URL = "https://billing.internal.example/api/charge"

def charge(customer_id: str, amount_cents: int, api_key: str) -> dict:
    resp = requests.post(
        BILLING_URL,
        json={"customer": customer_id, "amount": amount_cents},
        headers={"Authorization": f"Bearer {api_key}"},
>>>         verify=False,  # internal CA isn't in the trust store
        timeout=10,
    )
    resp.raise_for_status()
    return resp.json()
```

## Secure
```python
import requests

BILLING_URL = "https://billing.internal.example/api/charge"
INTERNAL_CA = "/etc/ssl/certs/internal-ca.pem"

def charge(customer_id: str, amount_cents: int, api_key: str) -> dict:
    resp = requests.post(
        BILLING_URL,
        json={"customer": customer_id, "amount": amount_cents},
        headers={"Authorization": f"Bearer {api_key}"},
+++         verify=INTERNAL_CA,  # trust our CA; chain and hostname are still checked
        timeout=10,
    )
    resp.raise_for_status()
    return resp.json()
```

## Why
`verify=False` makes `requests` accept any certificate for any name. Anyone who can intercept the connection presents their own certificate, receives the bearer token, and can change the charge before relaying it. The `InsecureRequestWarning` it prints is usually silenced next.

## Fix
Point `verify` at the CA bundle that signed the internal service, or set `REQUESTS_CA_BUNDLE` for the process. Verification stays on, so only certificates from your CA, for the right hostname, are accepted.
