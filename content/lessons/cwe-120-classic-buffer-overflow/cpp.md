# CWE-120
applicability: native
context: C strings

## Vulnerable
```c
struct user {
    char name[32];
    int  is_admin;
};

void set_name(struct user *u, const char *input) {
>>>     strcpy(u->name, input);          /* no size check */
}
```

## Secure
```c
struct user {
    char name[32];
    int  is_admin;
};

int set_name(struct user *u, const char *input) {
+++     size_t len = strnlen(input, sizeof u->name);
+++     if (len == sizeof u->name)       /* doesn't fit with the terminator */
+++         return -1;
+++     memcpy(u->name, input, len + 1);
    return 0;
}
/* In C++: use std::string and the problem disappears. */
```

## Why
`strcpy` copies until it finds a NUL byte. Sign up as 35 `A`s: the first 32 fill `name`, and the last three plus the terminator land in `is_admin`, which is now `0x00414141`. In C anything nonzero means yes, so congratulations, you're an admin — no shellcode required.

## Fix
Check the length against the destination before copying, or use size-aware APIs. Ban `strcpy`, `strcat`, `sprintf` and `gets` in your codebase (compiler warnings and linters can enforce it).
