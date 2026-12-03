# CWE-78
applicability: native
context: POSIX system() vs posix_spawn

## Vulnerable
```c
void ping_host(const char *host) {
    char cmd[256];
>>>     snprintf(cmd, sizeof cmd, "ping -c 1 %s", host);
>>>     system(cmd);
}
```

## Secure
```c
#include <spawn.h>
#include <sys/wait.h>
extern char **environ;

int ping_host(const char *host) {
+++     if (!is_valid_hostname(host)) return -1;      /* [A-Za-z0-9.-], no leading '-' */
+++     char *const argv[] = {"ping", "-c", "1", "--", (char *)host, NULL};
    pid_t pid;
+++     if (posix_spawnp(&pid, "ping", NULL, NULL, argv, environ) != 0) return -1;
    int status;
    waitpid(pid, &status, 0);
    return status;
}
```

## Why
`system()` passes the string to `/bin/sh -c`, so `host = "x; rm -rf ~"` runs a second command.

## Fix
Execute the program directly with an argv array (`posix_spawnp` or `fork` + `execvp`): no shell, no metacharacters. Validate the input and use `--`.
