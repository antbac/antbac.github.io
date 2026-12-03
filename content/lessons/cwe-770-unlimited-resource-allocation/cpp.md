# CWE-770
applicability: native
context: HTTP body handling

## Vulnerable
```c
char *read_body(int fd, const struct headers *h) {
    size_t len = strtoull(get_header(h, "Content-Length"), NULL, 10);
>>>     char *body = malloc(len + 1);         /* client decides how much we allocate */
    if (!body) return NULL;
    read_exact(fd, body, len);
    body[len] = '\0';
    return body;
}
```

## Secure
```c
#define MAX_BODY (1024 * 1024)                /* 1 MiB */

char *read_body(int fd, const struct headers *h) {
    const char *cl = get_header(h, "Content-Length");
    if (!cl) return NULL;
    char *end;
    errno = 0;
    unsigned long long len = strtoull(cl, &end, 10);
+++     if (errno || *end != '\0' || len > MAX_BODY)
+++         return NULL;                        /* respond 413 Payload Too Large */
    char *body = malloc(len + 1);
    if (!body) return NULL;
    if (read_exact(fd, body, len) != 0) { free(body); return NULL; }
    body[len] = '\0';
    return body;
}
```

## Why
A client sends `Content-Length: 4000000000` (and maybe a trickle of data). Each connection pins gigabytes of memory; a few connections exhaust the server. `len + 1` can also wrap to `0` for `SIZE_MAX`.

## Fix
Enforce upper bounds on everything a client can make you allocate, plus connection limits and read timeouts.
