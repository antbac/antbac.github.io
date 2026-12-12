# CWE-362
applicability: native
context: POSIX setuid-root helper (TOCTOU, CWE-367)

## Vulnerable
```cpp
// Runs setuid root. Appends to a log file named by the *calling* user,
// who must have write access to it.
int append_log(const char* path, const std::string& line) {
>>>     if (access(path, W_OK) != 0) {
        return -1;
    }
>>>     int fd = open(path, O_WRONLY | O_APPEND);
    if (fd < 0) return -1;
    ssize_t n = write(fd, line.data(), line.size());
    close(fd);
    return n == static_cast<ssize_t>(line.size()) ? 0 : -1;
}
```

## Secure
```cpp
// Runs setuid root. Appends to a log file named by the *calling* user,
// who must have write access to it.
int append_log(const char* path, const std::string& line) {
    uid_t saved = geteuid();
+++     if (seteuid(getuid()) != 0) return -1;          // act as the real user
+++     int fd = open(path, O_WRONLY | O_APPEND | O_NOFOLLOW);
+++     if (seteuid(saved) != 0) abort();               // restore privileges
    if (fd < 0) return -1;
    ssize_t n = write(fd, line.data(), line.size());
    close(fd);
    return n == static_cast<ssize_t>(line.size()) ? 0 : -1;
}
```

## Why
`access()` checks the path with the real user's rights, then `open()` resolves the same path again as root. Between the two calls the attacker replaces their own log file with a symlink to `/etc/passwd` or `/etc/sudoers`, and root appends attacker-controlled text there. Running the swap in a loop wins the race quickly.

## Fix
Dropping the effective UID to the caller before `open()` makes the kernel check permissions at the moment of use, on the file actually opened, so there is no separate check to race. `O_NOFOLLOW` additionally refuses a symlink in the last path component. The `access(2)` man page warns against the check-then-open pattern for exactly this reason.
