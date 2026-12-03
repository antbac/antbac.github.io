# CWE-20
applicability: native
context: C number parsing

## Vulnerable
```c
int add_to_cart(struct cart *c, const char *product, const char *qty_str) {
>>>     int qty = atoi(qty_str);          /* "-5" -> -5, "abc" -> 0, overflow is UB */
    return cart_add(c, product, qty);
}
```

## Secure
```c
#include <errno.h>
#include <stdlib.h>

int add_to_cart(struct cart *c, const char *product, const char *qty_str) {
    char *end;
    errno = 0;
    long qty = strtol(qty_str, &end, 10);
+++     if (errno != 0 || end == qty_str || *end != '\0')
+++         return -1;                    /* not a clean integer */
+++     if (qty < 1 || qty > 100)
+++         return -1;                    /* business rule */
    return cart_add(c, product, (int)qty);
}
```

## Why
`atoi` has no error reporting: negative quantities pass, junk becomes 0, and out-of-range values are undefined behaviour.

## Fix
Use `strtol`/`strtoul` with full error checking (or `std::from_chars` in C++17), then enforce the allowed range.
