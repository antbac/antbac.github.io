<!--
  Sources:
  https://cwe.mitre.org/data/definitions/916.html (Use of Password Hash With Insufficient Computational Effort)
  https://cwe.mitre.org/data/definitions/759.html (Use of a One-Way Hash without a Salt)
  https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html (Argon2id m=19 MiB t=2 p=1; scrypt N=2^17 r=8 p=1; bcrypt cost >= 10, 72-byte limit; PBKDF2-HMAC-SHA256 600,000 iterations)
  https://pages.nist.gov/800-63-4/sp800-63b.html (NIST SP 800-63B: salted, memory-hard or iterated KDFs for stored verifiers)
  https://trust.okta.com/security-advisories/okta-ad-ldap-delegated-authentication-username/ (Okta, Nov 2024: bcrypt cache key over userId + username + password, usernames of 52+ characters)
  https://josephscott.org/blog/okta-bcrypt-and-52-character-usernames/ (why 52 characters: bcrypt only reads the first 72 bytes)
  https://developer.paypal.com/community/blog/ ("The Speed Trap: Why Fast Hashing Fails at Password Security", 2026; LinkedIn 2012 breach, unsalted SHA-1)
  https://dbugs.ptsecurity.com/vulnerability/PT-2026-25582 (Flowise, 2026: default bcrypt cost of 5)
  https://nvd.nist.gov/vuln/detail/CVE-2026-56272 and https://github.com/advisories/GHSA-x2g5-fvc2-gqvp (Flowise < 3.0.13, bcrypt cost 5)
  https://blog.korelogic.com/blog/2016/05/19/linkedin_passwords_2016 (LinkedIn 2016 dump: 81%, then ~86%, of users' passwords recovered within days)
  https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/Password_Storage_Cheat_Sheet.md (pre-hashing bcrypt is dangerous: NUL bytes, password shucking; layered legacy hashes should be replaced at next login)
  Okta advisory conditions: delegated auth, no MFA, 52+ char username, prior login cached, cache used first when the AD/LDAP agent is down or unreachable; fixed Oct 30 2024 by moving to PBKDF2
  https://pkg.go.dev/golang.org/x/crypto/bcrypt (GenerateFromPassword returns ErrPasswordTooLong above 72 bytes)
  https://doc.libsodium.org/password_hashing/default_phf (crypto_pwhash_str, Argon2id)
  https://argon2-cffi.readthedocs.io/ (PasswordHasher, check_needs_rehash)
-->
# CWE-916
order: 31
name: Use of Password Hash With Insufficient Computational Effort
short: Weak Password Hashing
category: Cryptography

## Summary
Sooner or later, assume your user table leaks: a SQL injection, a stolen backup, a misconfigured bucket. What protects your users then is how you stored their passwords. Storing a **hash** instead of the password is the right idea, but the hash has to be *slow* and *salted*. General-purpose hashes such as MD5, SHA-1 and SHA-256 are built to be fast. A single modern GPU computes billions of SHA-256 hashes per second, so an attacker with the leaked hashes just hashes every word in a leaked-password list, every variation and every short string, and compares. Most real passwords fall within hours. Without a **salt** (a random value per user, stored next to the hash) it is even cheaper: one precomputed table cracks every account at once, and users with the same password have the same hash. A *password hashing function* fixes both problems. **Argon2id**, **scrypt**, **bcrypt** and **PBKDF2** take a per-user salt and a tunable **work factor** (iterations, memory or both), so each guess costs the attacker milliseconds instead of nanoseconds, and Argon2id and scrypt also need lots of memory, which makes GPUs and custom chips far less useful. The bug therefore comes in several flavours: a fast hash (`sha256(password)`), a fast hash with a salt (better, still fast), a proper algorithm with a tiny work factor (PBKDF2 with 1,000 iterations, bcrypt cost 4 or 5), or a home-made scheme. Walk-through: a forum stores `sha256(password)`. Its database dump appears on a leak site. The attacker sorts the hashes by frequency, cracks the 500 most common ones instantly, then runs a dictionary with rules on a rented GPU overnight and recovers most of the rest. They then try each email and password on banks, mail providers and shops, because people reuse passwords.

## Impact
A leak of password hashes becomes a leak of **passwords**. That means account takeover on your own site (including admins), and *credential stuffing* everywhere else the same users reused them. That second effect is why one weak site harms users far beyond it. LinkedIn's 2012 breach is the classic case: the hashes were unsalted SHA-1, and when the full dump (about 117 million accounts with an email and a password hash) surfaced in 2016, one cracking firm reported recovering the passwords of over 80% of the users in it within days. Weak defaults keep showing up in advisories: in 2026, for example, Flowise was reported to hash passwords with a default bcrypt cost of 5 (CVE-2026-56272). Algorithm *details* matter too. bcrypt only reads the first 72 bytes of its input. In 2024 Okta disclosed that it had built a login cache key as `bcrypt(userId + username + password)`. With a username of 52 characters or more, the password fell past byte 72 and was ignored, so after one successful login, anyone could log in to such an account with any password whenever the cache was used (when the AD/LDAP agent was down or unreachable) and MFA was off. Okta switched the cache to PBKDF2.

## Prevention
- Use a real password hashing function through a maintained library: **Argon2id** first choice, then scrypt, bcrypt, or PBKDF2-HMAC-SHA256 where FIPS compliance requires it. Never MD5, SHA-1, SHA-256 or SHA-512 on their own, and never your own construction.
- Use the library's high-level API (`argon2-cffi`'s `PasswordHasher`, Spring Security's `PasswordEncoder`, libsodium's `crypto_pwhash_str`, Go's `bcrypt`). It generates a random salt per password and stores the algorithm, parameters and salt inside the hash string, so you can't forget any of them.
- Pick a work factor at or above current OWASP guidance (Argon2id: 19 MiB memory, 2 iterations; scrypt: N=2^17; bcrypt: cost 10 or more; PBKDF2-HMAC-SHA256: 600,000 iterations) and tune it so one hash takes roughly a few hundred milliseconds on your hardware.
- Raise the cost over time. Old hashes keep their old parameters, so check them at login (`check_needs_rehash`, `upgradeEncoding`) and re-hash with the current settings while you have the plaintext. For a legacy fast-hash table, wrap the old hashes now (`argon2(sha1_hash)`) rather than waiting for every user to log in, and replace each wrapped hash with a direct hash of the password at that user's next login, since the layered form can be easier to crack.
- Know bcrypt's 72-byte limit. Reject longer input (Go does this for you), or use Argon2id. Don't feed bcrypt concatenations of other fields, as Okta's cache did, OWASP calls pre-hashing for bcrypt dangerous. If you must, use base64 of an HMAC keyed with a secret pepper: base64 avoids NUL bytes that cut the input short, and the key stops *password shucking* (testing hashes leaked from other sites directly). A plain `bcrypt(sha256(password))` is open to both.
- Compare with the library's `verify` function, which is constant-time, not with `==` on hex strings.
- Optionally add a **pepper**: a secret key kept outside the database (in a vault or HSM) and mixed in with HMAC, so a database-only leak can't be cracked at all. It complements a slow hash; it doesn't replace one.
- Rate-limit and monitor login attempts and support MFA. Slow hashing protects leaked hashes offline; online guessing needs its own defences, and a high work factor means login is CPU-heavy, so bound concurrent hashing to avoid making it a denial-of-service lever.

## Quiz
Q: Why is `sha256(salt + password)` with a random per-user salt still not good enough for password storage?
- [ ] SHA-256 has known collisions
- [x] SHA-256 is designed to be fast, so an attacker can still test billions of guesses per second against each leaked hash
- [ ] The salt has to be secret, and it is stored in the same row
> The salt stops precomputed tables and makes each account a separate job, which is good. But each guess still costs only one fast hash. Password hashing functions add a tunable work factor (and Argon2id and scrypt add memory) so every guess is expensive.

Q: Two users chose the password `Summer2026!`. The database stores unsalted SHA-1. What does an attacker learn from the leaked table even before cracking anything?
- [ ] Nothing, hashes look random
- [x] That both accounts share a password, and that cracking one hash cracks both
- [ ] The length of the password
> Without a salt the same input always gives the same hash. Attackers sort hashes by frequency, crack the most common ones first, and every match unlocks all accounts that used that password.

Q: A login cache stores `bcrypt(userId + username + password)`. Why could anyone log in to an account with a 60-character username using any password, once the cache was warm and being used?
- [ ] bcrypt cannot handle non-ASCII usernames
- [ ] The cache key was not salted
- [x] bcrypt only uses the first 72 bytes of its input, so with a long enough user ID and username the password is never hashed at all
> This is the 2024 Okta case (it also needed MFA to be off and the cache to be consulted, which happened when the AD/LDAP agent was unreachable). bcrypt silently truncated the input, so the cache key was identical whatever password was typed. Keep bcrypt input to the password (reject over 72 bytes) or use a function without the limit, such as Argon2id.

Q: Your app has used PBKDF2 with 10,000 iterations for years, and each stored hash records the iteration count it was made with. You raise the setting to 600,000. What happens to existing users' hashes?
- [ ] They are upgraded automatically, because the iteration count is global
- [x] They keep their old 10,000-iteration hashes until each user logs in and you re-hash the plaintext with the new settings
- [ ] They stop verifying, so every user has to reset their password
> The parameters are stored with each hash, so old hashes still verify but stay weak. Check for outdated parameters at login (`check_needs_rehash`, `upgradeEncoding`) and re-hash. For accounts that never log in, consider wrapping the old hash in the new function. (If the count were *not* stored with each hash, the third answer is what would happen, which is why the hash format should carry its parameters.)

Q: What is a pepper, and where should it live?
- [ ] A second salt, stored in another column of the users table
- [ ] A replacement for a slow hash that makes SHA-256 safe
- [x] A secret key mixed into every hash (for example with HMAC), kept outside the database in a vault, HSM or config secret
> A pepper only helps if the attacker who stole the database didn't also get the key. Kept elsewhere, it makes a database-only leak uncrackable. It is an extra layer on top of Argon2id or bcrypt, not a substitute.
