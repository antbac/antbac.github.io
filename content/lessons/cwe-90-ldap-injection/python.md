# CWE-90
applicability: native
context: ldap3 (login looks up the user's entry, then binds as it)

## Vulnerable
```python
from ldap3 import Connection

def find_user_dn(conn: Connection, username: str) -> str | None:
    conn.search(
        "ou=people,dc=example,dc=com",
>>>         f"(&(objectClass=person)(uid={username}))",
        attributes=[],
        size_limit=2,
    )
    if len(conn.entries) != 1:
        return None
    return conn.entries[0].entry_dn
```

## Secure
```python
from ldap3 import Connection
from ldap3.utils.conv import escape_filter_chars

def find_user_dn(conn: Connection, username: str) -> str | None:
    conn.search(
        "ou=people,dc=example,dc=com",
+++         f"(&(objectClass=person)(uid={escape_filter_chars(username)}))",
        attributes=[],
        size_limit=2,
    )
    if len(conn.entries) != 1:
        return None
    return conn.entries[0].entry_dn
```

## Why
The username is pasted into the filter text, so `*`, `(` and `)` in it become filter syntax. Requiring exactly one entry stops a bare `*`, but `adm*` still matches a single account, and `jsmith)(telephoneNumber=0*` asks a yes/no question about another attribute. If the login then answers differently for "no such user" and "wrong password", the attacker can enumerate accounts and read attributes one character at a time.

## Fix
`escape_filter_chars()` turns `*`, `(`, `)`, `\` and NUL into `\2a`, `\28`, `\29`, `\5c` and `\00`, so the directory searches for a uid that literally contains those characters and the shape of the filter can't change. If the value is ever placed in a DN instead, use `ldap3.utils.dn.escape_rdn()`.
