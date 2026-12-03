# CWE-787
applicability: native
context: C (binary protocol)

## Vulnerable
```c
#define NUM_SLOTS 16
static uint32_t slots[NUM_SLOTS];

void handle_set(const uint8_t *msg) {
    uint32_t index = read_u32(msg);       /* from the network */
    uint32_t value = read_u32(msg + 4);
>>>     slots[index] = value;
}
```

## Secure
```c
#define NUM_SLOTS 16
static uint32_t slots[NUM_SLOTS];

int handle_set(const uint8_t *msg) {
    uint32_t index = read_u32(msg);
    uint32_t value = read_u32(msg + 4);
+++     if (index >= NUM_SLOTS)
+++         return -1;                       /* reject instead of writing */
    slots[index] = value;
    return 0;
}
```

## Why
`index` is attacker-controlled. Any value ≥ 16 writes 4 attacker-chosen bytes at an attacker-chosen offset — a "write-what-where" primitive, which is usually enough for code execution.

## Fix
Validate every index against the array size (use unsigned types so negatives can't sneak past). In C++, `std::array::at()` throws on out-of-range access.
