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
+++     struct status_reply r = {0};      /* zero every byte, including padding */
    r.code = 0;
    r.uptime = get_uptime();
    snprintf(r.version, sizeof r.version, "%s", "1.4");
    send(fd, &r, sizeof r, 0);
}
/* Better: serialize field by field into a byte buffer with a fixed wire format. */
```

## Why
Padding bytes and the unused tail of `version` contain whatever was on the stack before — pointers (defeating ASLR), fragments of keys or other users' data. Kernel info leaks are often exactly this.

## Fix
Zero-initialize structures before filling them, or serialize explicit fields instead of sending raw memory.
