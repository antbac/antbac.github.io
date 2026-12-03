# CWE-121
applicability: native
context: C network handler

## Vulnerable
```c
void handle_client(int fd) {
    char buf[128];
    uint32_t len;
    if (recv(fd, &len, sizeof len, MSG_WAITALL) != sizeof len) return;
>>>     recv(fd, buf, ntohl(len), MSG_WAITALL);      /* length chosen by the client */
    process(buf, ntohl(len));
}
```

## Secure
```c
void handle_client(int fd) {
    char buf[128];
    uint32_t len;
    if (recv(fd, &len, sizeof len, MSG_WAITALL) != sizeof len) return;
    len = ntohl(len);
+++     if (len > sizeof buf) return;                  /* reject oversize messages */
+++     if (recv(fd, buf, len, MSG_WAITALL) != (ssize_t)len) return;
    process(buf, len);
}
/* Build with -fstack-protector-strong -D_FORTIFY_SOURCE=3 as defense in depth. */
```

## Why
`buf` lives on the stack, right below the saved return address, and the client picks how many bytes go into it. Send a length of 1000 followed by 1000 bytes, and everything past byte 128 tramples the stack frame, including the return address, so the function "returns" wherever the attacker wrote.

## Fix
Validate the length against the buffer size before reading. Compiler hardening (stack canaries, FORTIFY_SOURCE) and NX/ASLR make exploitation harder but don't fix the bug.
