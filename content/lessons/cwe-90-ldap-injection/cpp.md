# CWE-90
applicability: native
context: OpenLDAP C API (libldap)

## Vulnerable
```c
char *find_user_dn(LDAP *ld, const char *username) {
    char filter[512];
>>>     snprintf(filter, sizeof filter, "(&(objectClass=person)(uid=%s))", username);
    char *attrs[] = { "1.1", NULL };
    LDAPMessage *res = NULL;
    char *dn = NULL;
    if (ldap_search_ext_s(ld, "ou=people,dc=example,dc=com", LDAP_SCOPE_SUBTREE,
                          filter, attrs, 0, NULL, NULL, NULL, 2, &res) == LDAP_SUCCESS
        && ldap_count_entries(ld, res) == 1)
        dn = ldap_get_dn(ld, ldap_first_entry(ld, res));
    ldap_msgfree(res);
    return dn;
}
```

## Secure
```c
char *find_user_dn(LDAP *ld, const char *username) {
+++     struct berval in = { strlen(username), (char *)username }, esc;
+++     if (in.bv_len == 0 || ldap_bv2escaped_filter_value(&in, &esc) != 0) return NULL;
    char filter[512];
+++     snprintf(filter, sizeof filter, "(&(objectClass=person)(uid=%s))", esc.bv_val);
+++     ber_memfree(esc.bv_val);
    char *attrs[] = { "1.1", NULL };
    LDAPMessage *res = NULL;
    char *dn = NULL;
    if (ldap_search_ext_s(ld, "ou=people,dc=example,dc=com", LDAP_SCOPE_SUBTREE,
                          filter, attrs, 0, NULL, NULL, NULL, 2, &res) == LDAP_SUCCESS
        && ldap_count_entries(ld, res) == 1)
        dn = ldap_get_dn(ld, ldap_first_entry(ld, res));
    ldap_msgfree(res);
    return dn;
}
```

## Why
`snprintf` bounds the buffer but does nothing about filter syntax: `adm*` becomes a prefix search and `jsmith)(mail=a*` adds a condition, so the "exactly one entry" check turns into a yes/no oracle an attacker can use to list accounts and read attributes.

## Fix
`ldap_bv2escaped_filter_value()` from OpenLDAP's `ldap.h` returns a copy with `*`, `(`, `)`, `\` and NUL (and other control characters and every non-ASCII byte) hex-escaped, so the value can only be compared literally. Reject an empty username first: for empty input it returns success with `bv_val` set to NULL, which must not be passed to `%s`. Free the result with `ber_memfree()` once it has been copied into the filter.
