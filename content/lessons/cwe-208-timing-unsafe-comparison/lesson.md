<!--
  Sources:
  https://cwe.mitre.org/data/definitions/208.html (Observable Timing Discrepancy)
  https://github.com/openclaw/openclaw/security/advisories/GHSA-jmm5-fvh5-gf4p and https://nvd.nist.gov/vuln/detail/CVE-2026-28464 (OpenClaw < 2026.2.12: hooks token checked with ordinary string comparison; upgrade and rotate the token)
  https://nvd.nist.gov/vuln/detail/CVE-2026-27882 (Coolify < 4.0.0-beta.461: GitLab webhook secret compared with !==, CWE-208, GHSA-x525-46rq-mr8c)
  https://www.vulncheck.com/advisories/openclaw-timing-attack-in-hooks-token-authentication
  Crosby, Wallach, Riedi, "Opportunities and Limits of Remote Timing Attacks", ACM TISSEC 2009 (differences of tens of microseconds over the Internet, around 100 ns on a LAN, with enough samples)
  Van Goethem, Pöpper, Joosen, Vanhoef, "Timeless Timing Attacks", USENIX Security 2020 (concurrent HTTP/2 requests; response order instead of round-trip time, so network jitter stops mattering)
  https://docs.python.org/3/library/hmac.html#hmac.compare_digest (lengths and types may leak, values don't)
  https://nodejs.org/api/crypto.html#cryptotimingsafeequala-b (throws on different lengths)
  https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/MessageDigest.html#isEqual(byte[],byte[]) (constant-time since 6u17)
  https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.cryptographicoperations.fixedtimeequals
  https://pkg.go.dev/crypto/subtle#ConstantTimeCompare and https://pkg.go.dev/crypto/hmac#Equal
  https://docs.openssl.org/3.0/man3/CRYPTO_memcmp/
  https://paragonie.com/blog/2017/02/split-tokens-token-based-authentication-protocols-without-side-channels (split tokens: selector + verifier, so the database lookup doesn't compare the secret)
  https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html (authentication responses and timing, user enumeration)
  Xbox 360: https://free60.org/Timing_Attack/ (boot loader checks the 16-byte HMAC with memcmp; 2007 attack by Arnezami/Robinsod downgrades the kernel to an exploitable one) and Hackaday, 22 Sep 2007.
  Keyczar: https://groups.google.com/g/keyczar-discuss/c/VXHsoJSLKhM (Nate Lawson, May 2009: HMAC verify in Python and Java leaked timing).
  oauthlib PKCE: CVE-2026-49265 / GHSA-xpv3-w29h-x7cv (code_verifier compared with ==, fixed in 4.0.0).
  Linters: https://github.com/eslint-community/eslint-plugin-security (detect-possible-timing-attacks); a SonarQube rule for this could not be confirmed (Dec 2026 audit), so it is not named.
  Search inspiration (Dec 2026): a run of 2026 advisories tagged CWE-208 for webhook and hook tokens compared with == / !== (OpenClaw, Coolify, a GitLab plugin, nocodb, oauthlib PKCE code_verifier).
-->
# CWE-208
order: 35
name: Observable Timing Discrepancy
short: Timing-unsafe Secret Comparison
category: Cryptography

## Summary
Ordinary equality checks (`==`, `!==`, `String.equals`, `memcmp`, `bytes.Equal`) are built to be fast, so they **stop at the first byte that differs**. That is fine for comparing user names, but when one side is a secret (an API key, a webhook token, an HMAC signature, a password-reset token, a PKCE `code_verifier`) the time the comparison takes reveals *how many leading bytes the attacker got right*. The attacker doesn't need to see the secret. They send a guess, measure how long the rejection takes, and keep the candidate byte that is consistently a little slower. Then they move on to the next byte. A 32-character hex token stops being 16^32 guesses and becomes at most 32 × 16 candidate characters, each timed over many requests. The differences are tiny, nanoseconds per byte, but statistics makes them visible. Crosby, Wallach and Riedi showed in 2009 that with enough repeated samples, differences of tens of microseconds are measurable across the Internet and around 100 ns on a local network. The "Timeless Timing Attacks" research (USENIX Security 2020) removed network jitter altogether: two requests packed into one HTTP/2 packet arrive at the same moment, and only the order of the responses is observed. Walk-through: a deployment service accepts webhooks from a Git host and checks `if (req.headers["x-gitlab-token"] !== secret)`. The attacker scripts thousands of requests per candidate first character, ranks them by median response time, fixes the winner, and repeats. Once they have the secret, they can send forged "push" events that trigger deployments of whatever commit they name. The same class covers other observable timing: a login that returns instantly for unknown users but spends 100 ms hashing for real ones tells an attacker which accounts exist.

## Impact
A recovered token or signature means the attacker can do everything the token protects: forge webhooks that trigger builds and deployments, call admin APIs, forge signed cookies or links, or complete OAuth flows. Timing differences in login and reset flows leak which user accounts exist, which feeds credential stuffing and phishing. The bug keeps coming back because the vulnerable line is the most natural code to write and passes every functional test. In 2026 alone, advisories tagged CWE-208 included OpenClaw's hooks token (CVE-2026-28464, fixed in 2026.2.12, with the advice to rotate the token after upgrading), Coolify's GitLab webhook secret compared with `!==` (CVE-2026-27882), and a PKCE `code_verifier` compared with `==` in an OAuth library. It is also old: the Xbox 360's boot code checked a bootloader's HMAC hash with `memcmp`, and a 2007 timing attack used that to forge a passing hash and downgrade consoles to an older, exploitable kernel; Google's Keyczar library had the same bug in its HMAC verification (2009). Exploitation needs many requests and is noisy, so it is often rated medium severity. Rate limiting makes it slower but does not fix it, and the fix is a one-line change.

## Prevention
- Compare secrets with the platform's constant-time function: `hmac.compare_digest` (Python), `crypto.timingSafeEqual` (Node.js), `MessageDigest.isEqual` (Java), `CryptographicOperations.FixedTimeEquals` (.NET), `subtle.ConstantTimeCompare` or `hmac.Equal` (Go), and `CRYPTO_memcmp` or `sodium_memcmp` (C/C++).
- Compare fixed-length values. Most constant-time helpers still reveal (or throw on) a length mismatch, so compare HMAC digests, or hash both sides with SHA-256 first, instead of raw variable-length strings.
- Verify signatures by recomputing the expected MAC and comparing it in constant time, or use a library verify function (`hmac.Equal`, JWT and webhook SDK verifiers) that already does.
- Don't look up a secret token directly in the database (`WHERE token = ?`); index lookups are not constant-time either. Use the split-token pattern: a public selector finds the row, and a stored hash of the verifier is compared in constant time.
- Keep authentication paths uniform: hash a dummy password when the user doesn't exist, and send the same response for "unknown user" and "wrong password" (and for reset requests).
- Add rate limiting, lockout and alerting on repeated failures as defense in depth, and rotate any secret that was ever checked with a non-constant-time comparison.
- Lint for it as a safety net: rules such as eslint-plugin-security's `detect-possible-timing-attacks` (also ported to Semgrep) flag `==` and `===` in an `if` when one side is named exactly `password`, `token`, `secret` and the like. Name-based rules miss `webhookSecret` or `expectedSig` and raise false positives, so they don't replace review.

## Quiz
Q: Why does `if (provided === apiKey)` leak information about `apiKey`?
- [ ] JavaScript converts both strings to numbers first
- [x] The comparison returns as soon as a character differs, so the response time grows with the number of correct leading characters
- [ ] `===` writes the compared strings to the server log
> Early-exit comparison makes the time depend on the length of the matching prefix. Measured often enough, that lets an attacker recover the key one character at a time.

Q: The attacker is on the Internet and network jitter is far larger than the nanoseconds a comparison takes. Why can the attack still work?
- [ ] It can't: jitter makes remote timing attacks impossible
- [x] Jitter is random noise, so averaging many measurements per guess cancels it out, and techniques such as concurrent HTTP/2 requests compare response order instead of round-trip time
- [ ] The attacker can switch off the server's network buffering
> Noise raises the number of samples needed but doesn't remove the signal. Research has measured microsecond differences across the Internet, and "timeless" attacks sidestep jitter entirely.

Q: Node's `crypto.timingSafeEqual(a, b)` throws when the buffers have different lengths. What is the cleanest way to compare a user-supplied token with the expected one?
- [ ] Pad the shorter buffer with zeros until the lengths match
- [ ] Check `a.length === b.length` and fall back to `===` otherwise
- [x] Hash both values with SHA-256 and compare the two 32-byte digests with `timingSafeEqual`
> Hashing gives two fixed-length values, so there is no length to leak and nothing to throw. Padding can introduce false matches, and a fallback to `===` reintroduces the bug.

Q: A reset endpoint runs `SELECT user_id FROM resets WHERE token = ?`. What is the better design?
- [ ] Add `LIMIT 1` so the query stops sooner
- [x] Store a selector plus a hash of the verifier; look the row up by selector and compare the verifier hash in constant time
- [ ] Wrap the query in `hmac.compare_digest`
> A B-tree lookup on the secret itself compares the secret byte by byte inside the database. A split token only looks up the public half and checks the secret half in constant time.

Q: A login handler returns immediately when the user name isn't found but runs bcrypt when it is. Which statement is true?
- [x] The response time reveals which user names exist, so it should run a dummy hash for unknown users too
- [ ] It is safe because bcrypt's own comparison is constant-time
- [ ] It is safe because the error message is the same in both cases
> The comparison inside bcrypt is fine; the observable difference is the ~100 ms of hashing that only happens for real accounts. Same message, different timing, still an enumeration oracle.
