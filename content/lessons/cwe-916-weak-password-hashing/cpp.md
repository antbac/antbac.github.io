# CWE-916
applicability: native
context: OpenSSL / libsodium

## Vulnerable
```c
int store_password(sqlite3 *db, const char *email, const char *password) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    char hex[2 * SHA256_DIGEST_LENGTH + 1];
>>>     SHA256((const unsigned char *)password, strlen(password), digest);
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        sprintf(hex + 2 * i, "%02x", digest[i]);
    return db_insert_user(db, email, hex);
}
```

## Secure
```c
int store_password(sqlite3 *db, const char *email, const char *password) {
    char hash[crypto_pwhash_STRBYTES];
+++     if (crypto_pwhash_str(hash, password, strlen(password),
+++                           crypto_pwhash_OPSLIMIT_MODERATE,
+++                           crypto_pwhash_MEMLIMIT_MODERATE) != 0)
        return -1;   /* out of memory */
    return db_insert_user(db, email, hash);
}
```

## Why
A bare SHA-256 has no salt and no cost. Identical passwords share a hash, precomputed tables apply, and a leaked table can be attacked at full GPU speed.

## Fix
libsodium's `crypto_pwhash_str` uses Argon2id with a random salt and returns one printable string holding the algorithm, limits, salt and hash. Check logins with `crypto_pwhash_str_verify` and old hashes with `crypto_pwhash_str_needs_rehash`. Call `sodium_init()` once at startup.
