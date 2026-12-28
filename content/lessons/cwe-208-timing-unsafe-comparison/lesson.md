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
  Linters: https://github.com/eslint-community/eslint-plugin-security (detect-possible-timing-attacks); a SonarQube rule for this could not be confirmed (Dec 2026 audit), so it is not named.
  Search inspiration (Dec 2026): a run of 2026 advisories tagged CWE-208 for webhook and hook tokens compared with == / !== (OpenClaw, Coolify, a GitLab plugin, nocodb).
  https://emb3d.mitre.org/threats/TID-330 (Xbox 360: about 2200 microseconds between a valid and an invalid byte, 16 bytes * 256 = at most 4096 tries)
-->
# CWE-208
order: 35
name: Observable Timing Discrepancy
short: Timing-unsafe Secret Comparison
category: Cryptography

## Summary
Remember the children's game where someone hides a toy and calls out "warmer... colder..." while you search? You find it quickly, because every wrong guess tells you something. A careless secret comparison plays that game with attackers, and the hint is *how long it takes to say no*.

Ordinary equality checks (`==`, `!==`, `String.equals`, `memcmp`, `bytes.Equal`) are built to be fast, so they **stop at the first difference**. For user names that's fine. But when one side is a secret (an API key, a webhook token, an HMAC signature, a password-reset token), a guess that starts correctly is rejected slightly later than one that's wrong from the start. The response still says `401`. The stopwatch says "warmer".

Walk-through: a deployment service accepts webhooks from a Git host and checks `if (req.headers["x-gitlab-token"] !== secret)`. The secret is 32 hex characters. The attacker sends thousands of requests with tokens starting with `0`, thousands starting with `1`, and so on up to `f`, and compares the typical response times. Tokens starting with `7` are consistently a hair slower, so the first character is `7`. Next they try `70…`, `71…`, `72…`, and work their way along. Guessing the whole secret at once would mean up to 16^32 attempts, a number with 39 digits. One character at a time, it's at most 32 × 16 = 512 candidates, each timed many times. With the secret in hand, they send forged "push" events and the service deploys whatever they name.

Can anyone really measure that? A single byte costs nanoseconds, while the network adds milliseconds of noise. But noise is random and averages out; the signal doesn't. Researchers showed in 2009 that, with enough samples, differences of tens of microseconds can be measured across the internet and around 100 ns on a local network. In 2020, "Timeless Timing Attacks" got rid of network noise altogether: put two requests in one packet, so they arrive together, and just look at which answer comes back first. Real runtimes often compare several bytes at a time, which makes the attack harder. "Harder" is not a security control you want to explain in an incident report.

The same leak appears wherever a "no" takes a different amount of time depending on *why*. A login that answers instantly for unknown users, but spends 100 ms hashing the password for real ones, tells an attacker exactly who has an account.

## Impact
Whoever recovers a token or signature can do everything it protects: trigger builds and deployments, call admin APIs, forge signed cookies and links, or complete someone else's OAuth flow. Timing differences in login and reset forms reveal who has an account, which is a shopping list for phishing and credential stuffing.

A real incident: the **Xbox 360**. At boot, the console checked a 16-byte hash (an HMAC) that was meant to stop people from tampering with its boot code, and it compared the bytes with `memcmp`. In 2007, hackers found that a correct byte made the console take about 2.2 milliseconds longer to give up, an eternity by the standards of this lesson. So they didn't need the secret key. They tried values for the first byte until the console hesitated, then moved on to the second. Instead of 2^128 possible hashes, that's at most 16 × 256 = 4,096 tries. The forged hash let them downgrade consoles to an older kernel with a known hole, and run their own software. All that cryptography, undone by a function that was too quick to say no.

The bug keeps coming back, because the vulnerable line is the most natural one to write and it passes every functional test. Advisories from 2026 include OpenClaw's hooks token (CVE-2026-28464, with the advice to rotate the token after upgrading) and Coolify's GitLab webhook secret, compared with `!==` (CVE-2026-27882). To keep it in proportion: the attack needs a lot of requests and is noisy, so it's often rated medium severity. But the fix is usually one line, which makes it one of the best bargains in security.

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
- [ ] It doesn't: the caller only ever sees "unauthorized", whatever they send
- [x] The comparison stops at the first difference, so the more leading characters are right, the longer the rejection takes
- [ ] `===` is the problem: `==` compares the whole string
- [ ] The error response includes the expected value
> The message is the same every time, but the time it takes isn't. Measured often enough, that recovers the key piece by piece. `==` stops early too, as do `String.equals` and `memcmp`. Nothing in the response body needs to leak for this to work; the clock is the leak.

Q: A teammate proposes a fix: wait a random 0 to 20 ms before every rejection, so that the tiny timing difference drowns in noise. Does it work?
- [ ] Yes, 20 ms is millions of times larger than the nanoseconds being measured
- [ ] Yes, but only if the random delay comes from a cryptographically secure generator
- [ ] No, the delay has to be longer, at least a second
- [x] No, random noise averages out over many requests, while the difference caused by the secret stays
> Noise makes the attacker send more requests; it doesn't remove the signal. That's true for any size of random delay and any random generator, and the longer the delay, the more you punish your own users. Remove the difference instead: compare with a constant-time function, so there is nothing to measure.

Q: Node's `crypto.timingSafeEqual(a, b)` throws when the buffers have different lengths. What is the cleanest way to compare a user-supplied token with the expected one?
- [ ] Pad the shorter buffer with zeros until the lengths match
- [ ] Use `timingSafeEqual` when the lengths match, and `===` when they don't
- [x] Hash both values with SHA-256 and compare the two 32-byte digests with `timingSafeEqual`
- [ ] Wrap it in `try`/`catch` and let the request through if it throws
> Hashing gives two values of the same length, so there's no length to leak and nothing to throw. Padding can make two different tokens equal (one that ends in zero bytes and one that's simply shorter). Falling back to `===` gives a needless second code path and invites the original bug back in. Letting requests through on an error means the attacker only has to send a token of the wrong length.

Q: A reset endpoint runs `SELECT user_id FROM resets WHERE token = ?`. What is the better design?
- [x] Split the token in two: find the row by a public selector, then compare a hash of the secret half in constant time
- [ ] Add `LIMIT 1` so that the query stops sooner
- [ ] Nothing needs to change: the bound parameter already makes the query safe
- [ ] Fetch all the tokens and compare each one with `==` in the application
> The database compares the secret too, and its index lookups aren't constant-time. With a split token, the lookup only touches the public half. `LIMIT 1` doesn't change how the token is compared. The bound parameter stops SQL injection, which is a different problem. Comparing with `==` in your own code just moves the leak, and makes it slower.

Q: A login handler returns immediately when the user name isn't found, but runs bcrypt when it is. Both cases answer "Wrong user name or password". Which statement is true?
- [ ] It's safe, because both cases give the same message
- [ ] It's safe, because bcrypt compares hashes in constant time
- [ ] It's unsafe, and the fix is to use a faster hash than bcrypt
- [x] It's unsafe: the response time shows which user names exist, so unknown users should cost a dummy hash too
> Same words, different pause, like answering "Do I look good in this?" after four seconds of silence. bcrypt's own comparison may be fine, but the leak is the roughly 100 ms of hashing that only real accounts get. A faster hash would shrink the gap and hand a gift to anyone who steals the database (see CWE-916). Hash a dummy password for unknown users, so that both paths do the same work.
