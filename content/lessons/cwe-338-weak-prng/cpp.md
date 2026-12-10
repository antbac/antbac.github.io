# CWE-338
applicability: native
context: POSIX C / Linux getrandom

## Vulnerable
```c
void make_session_id(char out[33]) {
    static const char hex[] = "0123456789abcdef";
    static int seeded = 0;
    if (!seeded) {
>>>         srand((unsigned)time(NULL));
        seeded = 1;
    }
    for (int i = 0; i < 32; i++)
>>>         out[i] = hex[rand() % 16];
    out[32] = '\0';
}
```

## Secure
```c
int make_session_id(char out[33]) {
    static const char hex[] = "0123456789abcdef";
    unsigned char buf[16];
+++     if (getrandom(buf, sizeof buf, 0) != sizeof buf)
        return -1;   /* fail closed rather than fall back to rand() */
    for (int i = 0; i < 16; i++) {
        out[2 * i]     = hex[buf[i] >> 4];
        out[2 * i + 1] = hex[buf[i] & 0x0f];
    }
    out[32] = '\0';
    return 0;
}
```

## Why
`rand()` is a simple generator with no security guarantees, and seeding it with `time(NULL)` means the whole sequence depends on the second the process started. An attacker tries each second around the restart, reproduces the stream, and finds which seed matches a session ID they were given; every other session ID follows.

## Fix
`getrandom()` (`<sys/random.h>`) reads from the kernel CSPRNG and needs no seeding. On BSD and macOS use `arc4random_buf()`; libsodium's `randombytes_buf()` works everywhere. If the call fails, refuse to create the session instead of falling back.
