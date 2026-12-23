# CWE-59
applicability: native
context: C on Linux, serving files from a project's Git checkout

## Vulnerable
```c
/* Opens a file from a project's checkout for the raw-file endpoint. */
int open_workspace_file(int project_id, const char *name)
{
    char path[PATH_MAX];
    if (name[0] == '/' || strstr(name, "..") != NULL)
        return -1;                              /* no absolute paths, no ".." */
    int n = snprintf(path, sizeof path, "/srv/workspaces/%d/%s", project_id, name);
    if (n < 0 || (size_t)n >= sizeof path)
        return -1;
>>>     return open(path, O_RDONLY | O_CLOEXEC);
}
```

## Secure
```c
#include <linux/openat2.h>   /* struct open_how, RESOLVE_* (Linux 5.6+) */
#include <sys/syscall.h>

/* workspace_fd: open("/srv/workspaces/<id>", O_PATH | O_DIRECTORY | O_CLOEXEC) */
int open_workspace_file(int workspace_fd, const char *name)
{
    struct open_how how = {
        .flags = O_RDONLY | O_CLOEXEC | O_NOCTTY,
+++         .resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
    };
+++     return (int)syscall(SYS_openat2, workspace_fd, name, &how, sizeof how);
}
```

## Why
The checks only look at the characters of `name`. `open()` then follows every symlink in the path, so a committed link `docs/readme.md -> /etc/shadow` (or a linked directory `docs -> /`) opens a file far outside the workspace, with the server's permissions.

## Fix
`openat2()` with `RESOLVE_BENEATH` makes the kernel check each step of the path, including every symlink, and fail with `EXDEV` if the walk would leave the directory behind `workspace_fd`. Absolute paths and `..` that climb out are rejected the same way, and because the check happens during the open there is nothing to race. On kernels older than 5.6 it fails with `ENOSYS`; then fall back to `realpath()` and a prefix check.
