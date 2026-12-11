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
`memcmp` is optimised to stop at the first differing byte or word, so verification time depends on how much of the tag is correct. An attacker who can submit messages and time the rejection forges a valid tag piece by piece, without the key. That is how the Xbox 360's boot-time HMAC check, done with `memcmp`, was beaten in 2007 to downgrade consoles to an exploitable kernel.

## Fix
`CRYPTO_memcmp` (`<openssl/crypto.h>`) reads all 32 bytes whatever their contents and only reports equal or not equal. libsodium's `sodium_memcmp` does the same, and `crypto_auth_hmacsha256_verify` does the whole HMAC-SHA-256 check (plain `crypto_auth_verify` uses a different MAC, HMAC-SHA-512-256). Never use `memcmp`, `strcmp` or `==` on MACs, hashes or keys.
