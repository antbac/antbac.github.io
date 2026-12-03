# CWE-122
applicability: native
context: C (integer overflow in allocation)

## Vulnerable
```c
struct item { uint8_t data[64]; };

struct item *read_items(FILE *f, size_t *out_count) {
    uint64_t count;
    fread(&count, sizeof count, 1, f);                       /* from the file */
>>>     struct item *items = malloc(count * sizeof(struct item));   /* can wrap around */
    if (!items) return NULL;
    for (uint64_t i = 0; i < count; i++)
        fread(&items[i], sizeof(struct item), 1, f);
    *out_count = count;
    return items;
}
```

## Secure
```c
#define MAX_ITEMS 100000

struct item *read_items(FILE *f, size_t *out_count) {
    uint64_t count;
    if (fread(&count, sizeof count, 1, f) != 1) return NULL;
+++     if (count == 0 || count > MAX_ITEMS) return NULL;
+++     struct item *items = calloc(count, sizeof(struct item));  /* calloc checks overflow */
    if (!items) return NULL;
    for (uint64_t i = 0; i < count; i++) {
        if (fread(&items[i], sizeof(struct item), 1, f) != 1) { free(items); return NULL; }
    }
    *out_count = count;
    return items;
}
```

## Why
With `count = 0x0400000000000001`, `count * 64` overflows to `64`: `malloc` returns a 64-byte block, and the loop then writes far beyond it, corrupting the heap.

## Fix
Bound counts from untrusted input and let `calloc` (or `__builtin_mul_overflow`) detect overflowing size calculations.
