# CWE-918
applicability: native
context: libcurl

## Vulnerable
```c
CURLcode fetch_preview(const char *user_url, struct buffer *out) {
    CURL *curl = curl_easy_init();
>>>     curl_easy_setopt(curl, CURLOPT_URL, user_url);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, append_to_buffer);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    CURLcode rc = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    return rc;
}
```

## Secure
```c
static bool is_public(const struct sockaddr *sa) {
    if (sa->sa_family == AF_INET) {
        uint32_t ip = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
        uint8_t a = ip >> 24, b = (ip >> 16) & 0xFF;
        return !(a == 0 || a == 10 || a == 127 || a >= 224 ||
                 (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) ||
                 (a == 192 && b == 168) || (a == 100 && b >= 64 && b <= 127));
    }
    if (sa->sa_family == AF_INET6) {
        const struct in6_addr *ip = &((const struct sockaddr_in6 *)sa)->sin6_addr;
        return !(IN6_IS_ADDR_LOOPBACK(ip) || IN6_IS_ADDR_LINKLOCAL(ip) ||
                 IN6_IS_ADDR_V4MAPPED(ip) || IN6_IS_ADDR_UNSPECIFIED(ip) ||
                 (ip->s6_addr[0] & 0xFE) == 0xFC);              /* fc00::/7 */
    }
    return false;
}

/* libcurl calls this with the address it is about to connect to */
static curl_socket_t open_checked(void *ctx, curlsocktype purpose, struct curl_sockaddr *a) {
+++     if (!is_public(&a->addr)) return CURL_SOCKET_BAD;
    return socket(a->family, a->socktype, a->protocol);
}

CURLcode fetch_preview(const char *user_url, struct buffer *out) {
    CURL *curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_URL, user_url);
+++     curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
+++     curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
+++     curl_easy_setopt(curl, CURLOPT_OPENSOCKETFUNCTION, open_checked);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, append_to_buffer);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    CURLcode rc = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    return rc;
}
```

## Why
libcurl supports many protocols (`file://`, `gopher://`, `dict://`) and will connect to internal addresses, so a user URL can read local files or reach the cloud metadata service.

## Fix
Restrict protocols, disable redirects, and check the actual socket address in `CURLOPT_OPENSOCKETFUNCTION` — this validates the IP libcurl really connects to, so DNS rebinding doesn't help the attacker.
