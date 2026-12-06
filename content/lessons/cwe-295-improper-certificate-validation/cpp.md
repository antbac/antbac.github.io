# CWE-295
applicability: native
context: libcurl

## Vulnerable
```c
CURLcode charge(const char *json_body, struct curl_slist *headers, struct buffer *out) {
    CURL *curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_URL, "https://billing.internal.example/api/charge");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);   /* Authorization: Bearer ... */
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
>>>     curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);    /* "fix" for internal CA */
>>>     curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, append_to_buffer);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    CURLcode rc = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    return rc;
}
```

## Secure
```c
CURLcode charge(const char *json_body, struct curl_slist *headers, struct buffer *out) {
    CURL *curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_URL, "https://billing.internal.example/api/charge");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);   /* Authorization: Bearer ... */
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
+++     curl_easy_setopt(curl, CURLOPT_CAINFO, "/etc/ssl/certs/internal-ca.pem");
+++     curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
+++     curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, append_to_buffer);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    CURLcode rc = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    return rc;
}
```

## Why
`CURLOPT_SSL_VERIFYPEER 0` accepts any certificate chain and `CURLOPT_SSL_VERIFYHOST 0` skips the name check, so the bearer token goes to whoever answers the connection. The 2012 study of non-browser TLS code found these options misused in payment SDKs: Amazon's and PayPal's PHP libraries set `CURLOPT_SSL_VERIFYHOST` to `true` (1), which the libcurl of the time treated as "the certificate has some name" rather than "the name matches".

## Fix
Point `CURLOPT_CAINFO` at the internal CA and keep both checks on (`1L` and `2L` are libcurl's defaults; setting them explicitly documents intent and survives copy-paste). libcurl then rejects certificates that aren't from your CA or don't match the hostname.
