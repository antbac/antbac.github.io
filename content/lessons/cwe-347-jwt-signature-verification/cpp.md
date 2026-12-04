# CWE-347
applicability: native
context: hand-rolled HS256 verifier (OpenSSL HMAC)

## Vulnerable
```cpp
static const std::string secret = load_secret("JWT_SECRET");

std::string expected_signature(const std::string &alg, const std::string &signing_input) {
    if (alg == "HS256") return hmac_sha256(secret, signing_input);
    if (alg == "HS384") return hmac_sha384(secret, signing_input);
>>>     return "";                                    // unknown algorithm
}

bool verify(const Jwt &t) {
>>>     return constant_time_equal(expected_signature(t.header.alg, t.signing_input),
>>>                                t.signature);
}
```

## Secure
```cpp
static const std::string secret = load_secret("JWT_SECRET");

bool verify(const Jwt &t) {
+++     if (t.header.alg != "HS256") return false;   // the one algorithm we issue
+++     if (t.signature.size() != 32) return false;  // SHA-256 HMAC is always 32 bytes
    return constant_time_equal(hmac_sha256(secret, t.signing_input), t.signature);
}

// Better still, use a maintained library, e.g. jwt-cpp:
//   jwt::verify().allow_algorithm(jwt::algorithm::hs256{secret})
//       .with_issuer(ISSUER).with_audience("orders-api").verify(jwt::decode(token));
```

## Why
For an algorithm it doesn't recognize, `expected_signature` returns an empty string instead of failing. The attacker sends a header with `"alg": "none"` (or `"foo"`) and an empty signature part. Two empty strings compare equal, so the forged payload is accepted. This is the same bug that was found in HarbourJwt, a JWT library for the Harbour language, in 2026 (CVE-2026-23993). The constant-time comparison is correct but doesn't help, because it is comparing the wrong things.

## Fix
The verifier accepts only the algorithm the service actually issues and fails closed on anything else, including a signature of the wrong length. No branch can produce an "empty but valid" expected value. A library such as jwt-cpp does this and also checks `exp`, `iss` and `aud`.
