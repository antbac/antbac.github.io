# CWE-323
applicability: native
context: C with OpenSSL EVP (sensor readings sent to the cloud)

## Vulnerable
```c
int seal_reading(const unsigned char key[32], const unsigned char *pt, int pt_len,
                 unsigned char iv[12], unsigned char *ct, unsigned char tag[16])
{
    int len, ok;
>>>     uint64_t now = (uint64_t)time(NULL);
    memset(iv, 0, 12);
>>>     memcpy(iv, &now, sizeof now);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    ok = ctx && EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv)
            && EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len)
            && EVP_EncryptFinal_ex(ctx, ct + len, &len)
            && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}
```

## Secure
```c
int seal_reading(const unsigned char key[32], const unsigned char *pt, int pt_len,
                 unsigned char iv[12], unsigned char *ct, unsigned char tag[16])
{
    int len, ok;
+++     if (RAND_bytes(iv, 12) != 1)
+++         return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    ok = ctx && EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv)
            && EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len)
            && EVP_EncryptFinal_ex(ctx, ct + len, &len)
            && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}
```

## Why
The IV is the current time in seconds. Two readings sealed in the same second, a clock that resets to 1970 after a power cut, or two devices provisioned with the same key all produce the same key and IV. Readings have a fixed, guessable format, so one repeat exposes the other reading and lets an attacker recover the GCM authentication key and inject forged readings.

## Fix
`RAND_bytes` fills the 12-byte IV from OpenSSL's CSPRNG for every message, and the function fails closed if it can't. The caller sends `iv` alongside `ct` and `tag`. On devices without a reliable entropy source, use a persisted counter that survives reboots, or a misuse-resistant mode such as AES-GCM-SIV.
