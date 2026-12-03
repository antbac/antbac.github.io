# CWE-77
applicability: native
context: execvp (argument injection)

## Vulnerable
```c
int clone_repo(const char *repo_url, const char *dest) {
    pid_t pid = fork();
    if (pid == 0) {
>>>         execlp("git", "git", "clone", repo_url, dest, (char *)NULL);
        _exit(127);
    }
    int status;
    waitpid(pid, &status, 0);
    return status;
}
```

## Secure
```c
int clone_repo(const char *repo_url, const char *dest) {
+++     if (strncmp(repo_url, "https://", 8) != 0 || !is_allowed_repo(repo_url))
+++         return -1;                                  /* scheme + host allow-list */
    pid_t pid = fork();
    if (pid == 0) {
+++         execlp("git", "git", "clone", "--", repo_url, dest, (char *)NULL);
        _exit(127);
    }
    int status;
    waitpid(pid, &status, 0);
    return status;
}
```

## Why
There's no shell, but git interprets arguments that start with `-`: `--upload-pack=/bin/sh -c ...` as the URL makes git execute a command. `ext::` URLs are another git-specific trick.

## Fix
Validate the value (require `https://` and allowed hosts) and pass `--` so it can only be a positional argument.
