# CWE-284
applicability: native
context: POSIX file permissions

## Vulnerable
```c
int save_private_key(const char *path, const uint8_t *key, size_t len) {
>>>     int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666);   /* world-readable */
    if (fd < 0) return -1;
    write(fd, key, len);
    close(fd);
    return 0;
}
```

## Secure
```c
int save_private_key(const char *path, const uint8_t *key, size_t len) {
+++     int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;                /* refuses to follow a planted symlink */
    ssize_t n = write(fd, key, len);
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
}
```

## Why
With a typical umask of `022`, mode `0666` produces `rw-r--r--`: every local user can read the private key. Opening without `O_EXCL | O_NOFOLLOW` also lets an attacker pre-create a symlink and redirect the write.

## Fix
Create secrets with owner-only permissions (`0600`) and safe open flags. Apply least privilege to files, directories and service accounts.
