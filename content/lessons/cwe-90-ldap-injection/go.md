# CWE-90
applicability: native
context: go-ldap/ldap/v3

## Vulnerable
```go
func findUserDN(conn *ldap.Conn, username string) (string, error) {
	req := ldap.NewSearchRequest(
		"ou=people,dc=example,dc=com",
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false,
>>> 		fmt.Sprintf("(&(objectClass=person)(uid=%s))", username),
		[]string{"dn"}, nil,
	)
	res, err := conn.Search(req)
	if err != nil {
		return "", err
	}
	if len(res.Entries) != 1 {
		return "", errors.New("user not found")
	}
	return res.Entries[0].DN, nil
}
```

## Secure
```go
func findUserDN(conn *ldap.Conn, username string) (string, error) {
	req := ldap.NewSearchRequest(
		"ou=people,dc=example,dc=com",
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false,
+++ 		fmt.Sprintf("(&(objectClass=person)(uid=%s))", ldap.EscapeFilter(username)),
		[]string{"dn"}, nil,
	)
	res, err := conn.Search(req)
	if err != nil {
		return "", err
	}
	if len(res.Entries) != 1 {
		return "", errors.New("user not found")
	}
	return res.Entries[0].DN, nil
}
```

## Why
`fmt.Sprintf` with `%s` splices the raw username into the filter, so `*`, `(` and `)` in it are parsed as filter syntax. ZITADEL's LDAP login had the same bug, with `+` concatenation instead of `Sprintf` (CVE-2026-44671, fixed by wrapping the username in `ldap.EscapeFilter`): no direct password bypass, but enough for unauthenticated blind injection that enumerates users and their attributes.

## Fix
`ldap.EscapeFilter` replaces `*`, `(`, `)`, `\` and NUL (and any non-ASCII byte) with `\xx` hex escapes, so the directory compares the username as a literal value. For values that go into a DN, use the library's DN escaper, `ldap.EscapeDN`; don't reuse the filter escaper there.
