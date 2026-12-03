# CWE-863
applicability: native
context: C string comparison

## Vulnerable
```c
bool is_admin(const char *role) {
>>>     return strncmp(role, "admin", strlen(role)) == 0;
}
```

## Secure
```c
bool is_admin(const char *role) {
+++     return role != NULL && strcmp(role, "admin") == 0;
}
/* C++: return std::string_view(role) == "admin"; */
```

## Why
Comparing only `strlen(role)` characters means any *prefix* of "admin" matches — including the empty string. A user whose role is `""` or `"a"` is treated as an administrator.

## Fix
Compare complete strings. Authorization checks deserve unit tests for the negative cases: empty values, prefixes, different case.
