# CWE-306
applicability: native
context: TCP management daemon

## Vulnerable
```c
void handle_command(int client, const char *line) {
    if (strcmp(line, "REBOOT") == 0) {
>>>         reboot_device();                  /* anyone who can connect can do this */
    } else if (strncmp(line, "SET_DNS ", 8) == 0) {
>>>         set_dns(line + 8);
    }
}
/* listening on 0.0.0.0:9000 */
```

## Secure
```c
#include <openssl/crypto.h>

void handle_command(struct session *s, const char *line) {
    if (!s->authenticated) {
        /* first line must be: AUTH <token> */
+++         if (strncmp(line, "AUTH ", 5) == 0 && strlen(line + 5) == TOKEN_LEN &&
+++             CRYPTO_memcmp(line + 5, admin_token, TOKEN_LEN) == 0) {
+++             s->authenticated = true;
+++         }
        return;
    }
    if (strcmp(line, "REBOOT") == 0) reboot_device();
    else if (strncmp(line, "SET_DNS ", 8) == 0) set_dns(line + 8);
}
/* Bind to 127.0.0.1 unless remote management is really needed — and then use TLS. */
```

## Why
The protocol has no authentication step at all. Embedded and appliance management ports like this are a recurring source of actively exploited vulnerabilities.

## Fix
Require authentication before any critical command, compare secrets in constant time, and limit the listening interface.
