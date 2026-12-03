# CWE-798
applicability: native
context: Embedded device web admin

## Vulnerable
```c
#define ADMIN_USER   "admin"
>>> #define SUPPORT_PASS "Sv3nd0r!2018"     /* same on every unit we ship */

bool check_login(const char *user, const char *pass) {
>>>     if (strcmp(user, "support") == 0 && strcmp(pass, SUPPORT_PASS) == 0)
        return true;                       /* "maintenance" backdoor */
    return strcmp(user, ADMIN_USER) == 0 && verify_hash(pass, cfg_admin_hash());
}
```

## Secure
```c
#define ADMIN_USER "admin"

bool check_login(const char *user, const char *pass) {
+++     if (!cfg_admin_hash())                /* no password set yet: only the */
+++         return false;                     /* first-boot setup page is reachable */
+++     return strcmp(user, ADMIN_USER) == 0 && verify_hash(pass, cfg_admin_hash());
}

/* First boot: the owner must choose a password, or the device uses a unique
   random one printed on its label. Stored only as a salted hash (e.g. Argon2id). */
```

## Why
The support password is identical on every device and can't be changed by the owner. Running `strings firmware.bin` reveals it, and once one person publishes it, every unit on the internet is open. This is how the Mirai botnet took over hundreds of thousands of cameras and routers in 2016, using a short list of factory default logins.

## Fix
There is no shared account: each device has only the owner's credential, set on first boot (or a unique per-device default), stored as a salted hash. Vendor support should use an owner-approved, per-device and revocable mechanism instead of a universal password.
