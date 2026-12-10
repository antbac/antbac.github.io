<!--
  Sources:
  https://github.com/python/cpython/blob/main/Doc/library/random.rst ("should not be used for security purposes"; period 2**19937-1) and Lib/random.py (_randbelow_with_getrandbits: choice() draws getrandbits(k) with rejection)
  https://github.com/fx5/not_random and https://jia.je/ctf-writeups/misc/pyrand.html (MT19937 state recovered from truncated outputs, e.g. 8-bit randint values, with more samples)
  https://pkg.go.dev/math/rand ("might be easily predictable regardless of how it's seeded"; auto-seeded since Go 1.20; Seed a no-op since Go 1.24)
  https://cwe.mitre.org/data/definitions/338.html (Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG))
  https://cwe.mitre.org/data/definitions/330.html (Use of Insufficiently Random Values, the parent class)
  https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html ("Secure Random Number Generation": CSPRNG per language)
  https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html (reset tokens: CSPRNG, single use, expiry)
  https://codeql.github.com/codeql-query-help/javascript/js-insecure-randomness/ (CodeQL js/insecure-randomness)
  https://github.com/advisories/GHSA-92hr-gmr6-h8cp (Etherpad <= 1.8.14, fixed in 3.3.0: author, session and readonly IDs from Math.random(), now crypto.getRandomValues)
  https://dev.to/ofri-peretz/mathrandom-is-not-random-enough-i-found-it-building-api-keys-in-a-57k-star-repo-2pl1 (2026 write-up: API keys built from Math.random())
  https://docs.python.org/3/library/random.html ("should not be used for security purposes"; use secrets) and https://docs.python.org/3/library/secrets.html
  https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/Random.html (48-bit seed, linear congruential formula; "not cryptographically secure")
  https://learn.microsoft.com/en-us/dotnet/api/system.random (not suitable for security; use RandomNumberGenerator)
  https://pkg.go.dev/math/rand/v2 ("should not be used for security-sensitive work"; use crypto/rand)
  https://v8.dev/blog/math-random (V8 Math.random is xorshift128+, 128 bits of state)
  Well-known state-recovery results: MT19937 from 624 consecutive 32-bit outputs; java.util.Random from two nextInt() outputs (brute-force the 16 missing bits); xorshift128+ from a handful of Math.random() doubles with an SMT solver.
  Search inspiration (Dec 2026): several 2026 GitHub advisories tagged CWE-330/CWE-338 for tokens and API keys built from Math.random().
-->
# CWE-338
order: 34
name: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)
short: Weak Random Tokens (PRNG)
category: Cryptography

## Summary
Much of security rests on values an attacker can't guess: session IDs, password-reset and email-verification tokens, API keys, invitation links, CSRF tokens, OAuth `state` values, one-time codes, salts and keys. Those are only unguessable if they come from a **cryptographically secure** random number generator (a CSPRNG), which is seeded from the operating system's entropy and designed so that seeing any number of outputs tells you nothing about the next one. The *default* random functions in most languages are not that. `Math.random()` (xorshift128+ in V8), Python's `random` (Mersenne Twister), `java.util.Random` (a 48-bit linear congruential generator), .NET's `System.Random`, Go's `math/rand` and C's `rand()` are built to be fast and statistically even for simulations, games and shuffling, not to resist prediction. Their output is not designed to hide their internal state (48 bits for `java.util.Random`, 128 for xorshift128+, about 2.5 KB for Mersenne Twister), so an attacker who sees enough values, often only a few, can **recover the state and compute every past and future value**. Mersenne Twister falls to 624 consecutive 32-bit outputs (more when each value reveals only some of the bits, as when picking characters from an alphabet); `java.util.Random` to two `nextInt()` results plus a brute force of 2^16 possibilities; V8's `Math.random()` to a handful of doubles fed to an SMT solver. Seeding makes it worse: with `srand(time(NULL))` or `new Random(System.currentTimeMillis())` the attacker only has to try one seed per second (or per millisecond) of the window in which the process could have started: thousands to a few million candidates, all quick to test. Walk-through: a web app sends password-reset links whose token is 20 characters picked with `Math.random()`. The attacker requests resets for their own account a few times, collects the tokens from their mailbox, solves for the generator's state, then requests a reset for the victim's account and computes the token that the server just emailed to the victim. They never see the victim's inbox; they just predict it.

## Impact
An attacker who can predict "random" values can forge whatever those values protect: **take over accounts** through predicted reset or magic-login tokens, **hijack sessions** by computing other users' session IDs, guess API keys and invitation or share links, bypass CSRF tokens and OAuth `state` checks, or predict one-time codes. When the weak generator produced a key, IV or nonce, the encryption built on it can be broken outright. The bug is easy to miss because the output *looks* random and passes every functional test. It keeps turning up: Etherpad generated author, session and read-only pad IDs with `Math.random()` on both client and server until its 3.3.0 release (GHSA-92hr-gmr6-h8cp), and code scanners such as CodeQL's `js/insecure-randomness` flag the same pattern for passwords and API keys across many projects. A long length doesn't help: a 64-character token from a predictable generator is exactly as guessable as its seed or state.

## Prevention
- Use the platform CSPRNG for anything an attacker must not guess: `secrets` in Python, `crypto.randomBytes` / `crypto.randomUUID` / `crypto.getRandomValues` in JavaScript, `SecureRandom` in Java, `RandomNumberGenerator` in .NET, `crypto/rand` in Go, and `getrandom()`, `arc4random_buf()` or libsodium's `randombytes_buf()` in C/C++.
- Never seed a generator yourself for security values. A fixed seed or the current time makes the whole sequence reproducible; a CSPRNG seeds itself from the OS.
- Prefer a helper that does the encoding for you (`secrets.token_urlsafe(32)`, `RandomNumberGenerator.GetString`, `crypto.randomUUID()`) over hand-rolled loops. When you do pick characters yourself, use an unbiased integer function (`secrets.choice`, `crypto.randomInt`, `RandomNumberGenerator.GetInt32`) rather than `byte % alphabet.length`, which favours some characters.
- Size tokens for the threat: at least 128 bits of entropy (16 random bytes) for session IDs, reset tokens and API keys.
- Randomness is necessary, not sufficient: make tokens single-use and short-lived, store only a hash of long-lived ones (API keys, reset tokens), compare them in constant time, and rate-limit guessing.
- Keep the fast generators for what they are good at (simulations, sampling, jitter, shuffling non-secret data) and make the difference visible: lint for `Math.random`, `random.*`, `java.util.Random`, `System.Random`, `math/rand` and `rand()` in authentication, session and token code (CodeQL, Semgrep and SonarQube all have rules for this).

## Quiz
Q: A reset token is built from 40 characters, each chosen with `Math.random()`. Why is it not safe even though it is long?
- [ ] 40 characters is too short for a reset token
- [x] `Math.random()` has a small internal state that can be recovered from a few observed outputs, so the attacker can compute the token instead of guessing it
- [ ] `Math.random()` only returns numbers between 0 and 1, so it can't pick letters
> Length only matters when each character is independently unpredictable. With a non-cryptographic generator the attacker attacks the generator's state (128 bits for xorshift128+, recoverable from a few outputs), not the token's length.

Q: A C service seeds with `srand(time(NULL))` at startup and generates session IDs with `rand()`. The attacker knows roughly when the service restarted. What do they need to do?
- [ ] Collect 624 session IDs to rebuild the state
- [x] Try every seed in a small time window around the restart and see which one reproduces a session ID they have
- [ ] Nothing works: `rand()` output is unpredictable without the seed
> The seed is a Unix timestamp, so a window of an hour is only 3,600 candidates. Each one regenerates the whole sequence, which then predicts every other session ID.

Q: Which of these is an appropriate use of Python's `random` module?
- [x] Shuffling the order of quiz questions shown to a student
- [ ] Generating the 6-digit code in a login confirmation email
- [ ] Creating an invitation link that grants access to a private workspace
> Shuffling non-secret data only needs an even distribution. Anything that grants access if guessed (login codes, invitation links, session IDs, keys) needs `secrets` or `os.urandom`.

Q: Your API keys now come from a CSPRNG with 32 random bytes. What else still matters?
- [ ] Nothing: with enough entropy, storage and comparison don't matter
- [ ] Re-generating each key every few seconds
- [x] Storing only a hash of each key, comparing in constant time, and being able to revoke and expire keys
> Unpredictability stops guessing; it doesn't stop a database leak or a timing side channel. Hash keys at rest, compare with a constant-time function, and give them a lifecycle.

Q: Why is `chars[bytes[i] % chars.length]` with a 62-character alphabet slightly weaker than `secrets.choice(chars)`?
- [x] 256 isn't a multiple of 62, so the first 8 characters come up a little more often than the rest (modulo bias)
- [ ] The modulo operator leaks timing information
- [ ] `%` can return negative values for random bytes
> 256 = 4 × 62 + 8, so values 0 to 7 have five byte values mapping to them and the others four. The bias is small, but library helpers such as `secrets.choice`, `crypto.randomInt` and `RandomNumberGenerator.GetInt32` avoid it entirely by rejection sampling.
