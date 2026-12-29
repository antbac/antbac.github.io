# CWE-636
applicability: native
context: Firmware updater, OpenSSL 3 (ECDSA key; Bytes is std::vector<unsigned char>)

## Vulnerable
```cpp
using MdCtx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

bool signature_ok(EVP_PKEY *key, const Bytes &image, const Bytes &sig) {
    MdCtx ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) != 1)
        return false;
>>>     return EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), image.data(), image.size());
}

bool install(EVP_PKEY *key, const Bytes &image, const Bytes &sig) {
    return signature_ok(key, image, sig) && write_flash(image);
}
```

## Secure
```cpp
using MdCtx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

bool signature_ok(EVP_PKEY *key, const Bytes &image, const Bytes &sig) {
    MdCtx ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) != 1)
        return false;
+++     return EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), image.data(), image.size()) == 1;
}

bool install(EVP_PKEY *key, const Bytes &image, const Bytes &sig) {
    return signature_ok(key, image, sig) && write_flash(image);
}
```

## Why
`EVP_DigestVerify` returns `1` for a good signature and `0` for one that doesn't match, but it can also return a negative number when something goes wrong. Turned into a `bool`, every number except `0` is `true`. With an ECDSA key, a "signature" of four junk bytes can't be parsed, the function returns `-1`, and the attacker's firmware is installed. A well-formed but wrong signature *is* refused, so an ordinary test passes.

## Fix
`== 1` accepts the one documented success value, and everything else counts as a refusal. Compare every OpenSSL call with the success value in its manual page. That is often `1`, but not always: `SSL_get_verify_result` reports success as `X509_V_OK`, which is `0`. Even OpenSSL's own authors have slipped here: in 2008, OpenSSL treated the error value for a malformed signature in a TLS handshake as success (CVE-2008-5077). Add a test with a garbage signature and one with an empty one.
