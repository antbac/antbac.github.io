# CWE-90
applicability: native
context: JNDI (javax.naming.directory)

## Vulnerable
```java
String findUserDn(DirContext ctx, String username) throws NamingException {
    SearchControls sc = new SearchControls();
    sc.setSearchScope(SearchControls.SUBTREE_SCOPE);
    sc.setReturningAttributes(new String[0]);
    sc.setCountLimit(2);
>>>     String filter = "(&(objectClass=person)(uid=" + username + "))";
    List<SearchResult> found = Collections.list(
            ctx.search("ou=people,dc=example,dc=com", filter, sc));
    return found.size() == 1 ? found.get(0).getNameInNamespace() : null;
}
```

## Secure
```java
String findUserDn(DirContext ctx, String username) throws NamingException {
    SearchControls sc = new SearchControls();
    sc.setSearchScope(SearchControls.SUBTREE_SCOPE);
    sc.setReturningAttributes(new String[0]);
    sc.setCountLimit(2);
+++     String filter = "(&(objectClass=person)(uid={0}))";
    List<SearchResult> found = Collections.list(
+++             ctx.search("ou=people,dc=example,dc=com", filter, new Object[] { username }, sc));
    return found.size() == 1 ? found.get(0).getNameInNamespace() : null;
}
```

## Why
Concatenating the username into the filter lets the user write filter syntax: `adm*` matches by prefix, and `jsmith)(description=a*` adds a test on another attribute. Combined with a login that behaves differently when an entry is found, that leaks account names and attribute values one guess at a time.

## Fix
The `search(name, filterExpr, filterArgs, controls)` overload is JNDI's prepared statement: `{0}` is replaced with `username` after escaping `*`, `(`, `)`, `\` and NUL, so the value can only ever be compared, never parsed. With Spring LDAP, `LdapQueryBuilder.query().where("uid").is(username)` does the same.
