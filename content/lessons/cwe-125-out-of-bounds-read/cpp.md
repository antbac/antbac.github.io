# CWE-125
applicability: native
context: C (Heartbleed pattern)

## Vulnerable
```c
/* packet: [2-byte length][payload...] */
void handle_heartbeat(int fd, const uint8_t *packet, size_t packet_len) {
    uint16_t claimed = (packet[0] << 8) | packet[1];
    uint8_t *reply = malloc(claimed);
    if (!reply) return;
>>>     memcpy(reply, packet + 2, claimed);   /* reads past the packet */
    send(fd, reply, claimed, 0);
    free(reply);
}
```

## Secure
```c
void handle_heartbeat(int fd, const uint8_t *packet, size_t packet_len) {
+++     if (packet_len < 2) return;
    uint16_t claimed = (packet[0] << 8) | packet[1];
+++     if (claimed > packet_len - 2) return;          /* silently drop, like the RFC says */
    uint8_t *reply = malloc(claimed);
    if (!reply) return;
    memcpy(reply, packet + 2, claimed);
    send(fd, reply, claimed, 0);
    free(reply);
}
```

## Why
The length field is trusted. A 3-byte packet claiming 65,535 bytes makes `memcpy` copy 64 KB of heap memory — private keys, session cookies, passwords — back to the attacker. This is precisely Heartbleed (CVE-2014-0160).

## Fix
Compare every length field against the amount of data actually received before using it.
