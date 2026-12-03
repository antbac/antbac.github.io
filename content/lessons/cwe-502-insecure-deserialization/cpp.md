# CWE-502
applicability: native
context: C (raw struct from the network)

## Vulnerable
```c
struct message {
    uint32_t type;
    char     text[64];
    void   (*handler)(struct message *);
};

void on_receive(int fd) {
    struct message msg;
>>>     recv(fd, &msg, sizeof msg, MSG_WAITALL);   /* bytes copied straight into the struct */
>>>     msg.handler(&msg);                         /* attacker-controlled function pointer */
}
```

## Secure
```c
typedef void (*handler_fn)(uint32_t type, const char *text);
static const handler_fn HANDLERS[] = { handle_ping, handle_chat, handle_quit };

void on_receive(int fd) {
    uint8_t raw[4 + 64];
    if (recv(fd, raw, sizeof raw, MSG_WAITALL) != sizeof raw) return;

+++     uint32_t type = read_u32_be(raw);                       /* parse field by field */
+++     if (type >= sizeof HANDLERS / sizeof HANDLERS[0]) return;
    char text[65];
    memcpy(text, raw + 4, 64);
    text[64] = '\0';
+++     HANDLERS[type](type, text);                             /* code chosen by us */
}
```

## Why
Copying untrusted bytes directly into a struct "deserializes" everything — including the function pointer. The attacker chooses which address the program jumps to.

## Fix
Treat the wire format as data: parse and validate each field explicitly, and never take code pointers, vtables or sizes from the input. Use schema-based formats (Protocol Buffers, FlatBuffers with the verifier) for complex messages.
