# CWE-200
applicability: native
context: C (uninitialized struct padding)

## Vulnerable
```c
struct status_reply {
    uint8_t  code;           /* 3 bytes of padding follow */
    uint32_t uptime;
    char     version[16];
};

void send_status(int fd) {
>>>     struct status_reply r;   /* stack garbage in padding and unused bytes */
    r.code = 0;
    r.uptime = get_uptime();
    strcpy(r.version, "1.4");
>>>     send(fd, &r, sizeof r, 0);
}
```

## Secure
```c
void send_status(int fd) {
    struct status_reply r;
+++     memset(&r, 0, sizeof r);          /* zero every byte, including padding */
    r.code = 0;
    r.uptime = get_uptime();
    snprintf(r.version, sizeof r.version, "%s", "1.4");
    send(fd, &r, sizeof r, 0);
}
/* Better: serialize field by field into a byte buffer with a fixed wire format. */
```

## Why
`send` copies all `sizeof r` bytes, not just the fields you set. The padding after `code` and the unused tail of `version` still hold whatever was on the stack before: pointers (which help defeat ASLR), fragments of keys, or another user's data. Many Linux kernel info leaks were exactly this.

## Fix
`memset` the whole structure before filling it in. Don't rely on `= {0}`: C only guarantees that the *members* are zeroed, and compilers may leave the padding bytes as they were. Better still, serialize each field explicitly instead of sending raw memory.
