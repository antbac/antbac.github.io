# CWE-208
applicability: native
context: C with OpenSSL (HMAC-tagged device messages)

## Vulnerable
```c
int verify_message(const unsigned char *key, size_t key_len,
                   const unsigned char *msg, size_t msg_len,
                   const unsigned char tag[32])
{
    unsigned char expected[32];
    unsigned int len = 0;
    if (!HMAC(EVP_sha256(), key, (int)key_len, msg, msg_len, expected, &len))
        return 0;
>>>     return memcmp(expected, tag, sizeof expected) == 0;
}
```

## Secure
```c
int verify_message(const unsigned char *key, size_t key_len,
                   const unsigned char *msg, size_t msg_len,
                   const unsigned char tag[32])
{
    unsigned char expected[32];
    unsigned int len = 0;
    if (!HMAC(EVP_sha256(), key, (int)key_len, msg, msg_len, expected, &len))
        return 0;
+++     return CRYPTO_memcmp(expected, tag, sizeof expected) == 0;
}
```

## Why
`memcmp` is optimised to stop at the first differing byte or word, so verification time depends on how much of the tag is correct. This is how the Xbox 360's signature check was beaten: an attacker who can submit messages and time the rejection forges a valid tag piece by piece, without the key.

## Fix
`CRYPTO_memcmp` (`<openssl/crypto.h>`) reads all 32 bytes whatever their contents and only reports equal or not equal. libsodium's `sodium_memcmp`, or `crypto_auth_verify` for the whole check, does the same. Never use `memcmp`, `strcmp` or `==` on MACs, hashes or keys.
