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
  Ashley Madison (2015, CynoSure Prime; coverage dated 10-11 Sep 2015): https://www.csoonline.com/article/552739/ashley-madison-coding-blunder-made-over-11-million-passwords-easy-to-crack.html, https://www.theregister.com/2015/09/11/cracktivists_pop_bland_ashley_madison_passwords_call_for_salt/, https://news.sophos.com/en-us/2015/09/10/11-million-ashley-madison-passwords-cracked-in-10-days, https://fortune.com/2015/09/11/ashley-madison-passwords/ (36 million bcrypt hashes, cost 12; $loginkey was MD5 over the username and lowercased password; code changed June 2012 but old tokens not regenerated; 11.2 million cracked in about 10 days)
  Cracking-time example in Summary is arithmetic, not a benchmark: 26^8 = 2.09e11 guesses; / 1e10 per second = 21 s; / 1e4 per second = 242 days.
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
Plan for the day your user table leaks: a SQL injection, a stolen backup, a storage bucket somebody made public "just for testing". On that day, the only thing between the thief and your users' passwords is how you stored them. Storing a **hash** (a one-way fingerprint) instead of the password is the right idea. But a hash can't be reversed, only *guessed*: the attacker hashes `123456`, looks for a match, then tries the next candidate. So the question that matters is how much each guess costs, and that's where the choice of hash goes wrong.

**The hash is too fast.** MD5, SHA-1 and SHA-256 were built to fingerprint large files quickly, and a single modern GPU computes billions of them per second. Take a password of eight lowercase letters: about 209 billion possibilities. At 10 billion guesses per second, trying *all* of them takes 21 seconds, less time than the user spent thinking it up. Slow the same attacker down to 10,000 guesses per second and the job takes about eight months. Your login page only computes one hash per login, so it won't notice the difference. The attacker, who needs billions, certainly will.

**There is no salt.** The SHA-256 of `123456` is `8d969eef…` in every database in the world, so attackers look it up in ready-made tables, and two users with the same password have visibly identical hashes. A **salt** is a random value generated per user, mixed into the hash and stored right next to it. It isn't a secret. As in cooking, the point is that every dish gets its own: each account now has to be cracked separately.

A real *password hashing function* fixes both. **Argon2id**, **scrypt**, **bcrypt** and **PBKDF2** take a salt and a **work factor**, a dial for how expensive one hash should be. Argon2id and scrypt also demand a chunk of memory per guess, which spoils the fun for GPUs that rely on running thousands of guesses side by side. The bug comes in four flavours: a fast hash, a fast hash with a salt (better, still fast), a proper function with the dial turned down to nearly nothing (PBKDF2 with 1,000 iterations, bcrypt cost 5), and something home-made.

Walk-through: a forum stores `sha256(password)`, and its database turns up on a leak site. The attacker sorts the table by hash. The value that appears most often is almost certainly `123456`, and one guess opens all those accounts at once. Next, a rented GPU runs through lists of leaked passwords plus the usual "clever" variations (`Summer2026!` fools nobody). By morning most of the table is plain text. Then comes the profitable part: trying each email and password at banks, mail providers and shops, because people reuse passwords.

## Impact
A leak of hashes becomes a leak of **passwords**. That means account takeover on your site, admins included, and *credential stuffing* everywhere else your users typed the same password. This is how a hobby forum ends up emptying somebody's web shop account. LinkedIn's 2012 breach is the classic: the hashes were unsalted SHA-1, and when the full dump (about 117 million accounts with an email and a password hash) surfaced in 2016, one cracking firm reported recovering the passwords of over 80% of the users in it within days.

A real incident where the *right* algorithm wasn't enough: when Ashley Madison, a dating site for people who are already married, was breached in 2015, its 36 million password hashes turned out to be bcrypt with a cost of 12. Good choice, and cracking them head-on looked hopeless. Then a hobby group called CynoSure Prime read the leaked source code and found a second column, `$loginkey`, a login token which for many older accounts was a plain **MD5** of the username and the *lowercased* password. They cracked the MD5 instead, then tried upper and lower case variations against the bcrypt hash to get the exact password: more than 11 million passwords in about ten days. The developers had fixed the code in June 2012, but never regenerated the old tokens. A vault door doesn't help much if you leave a copy of the contents on the porch.

Details bite in other ways too. bcrypt only reads the first 72 bytes of its input. In 2024 Okta disclosed that a login cache key was built as `bcrypt(userId + username + password)`. With a username of 52 characters or more, the password fell past byte 72 and was ignored. After one successful login, *any* password would do for such an account, whenever the cache was used (the AD/LDAP agent was down or unreachable) and MFA was off. Okta switched the cache to PBKDF2. And weak defaults are still around: in 2026 Flowise was reported to hash passwords with a default bcrypt cost of 5 (CVE-2026-56272).

## Prevention
- Use a real password hashing function through a maintained library: **Argon2id** first choice, then scrypt, bcrypt, or PBKDF2-HMAC-SHA256 where FIPS compliance requires it. Never MD5, SHA-1, SHA-256 or SHA-512 on their own, and never your own construction.
- Use the library's high-level API (`argon2-cffi`'s `PasswordHasher`, Spring Security's `PasswordEncoder`, libsodium's `crypto_pwhash_str`, Go's `bcrypt`). It generates a random salt per password and stores the algorithm, parameters and salt inside the hash string, so you can't forget any of them.
- Pick a work factor at or above current OWASP guidance (Argon2id: 19 MiB memory, 2 iterations; scrypt: N=2^17; bcrypt: cost 10 or more; PBKDF2-HMAC-SHA256: 600,000 iterations) and tune it so one hash takes roughly a few hundred milliseconds on your hardware.
- Raise the cost over time. Old hashes keep their old parameters, so check them at login (`check_needs_rehash`, `upgradeEncoding`) and re-hash with the current settings while you have the plaintext. For a legacy fast-hash table, wrap the old hashes now (`argon2(sha1_hash)`) rather than waiting for every user to log in, and replace each wrapped hash with a direct hash of the password at that user's next login, since the layered form can be easier to crack.
- Hunt down every *other* place the password ends up: "remember me" tokens, cache keys, legacy columns, logs. One fast hash of the same password undoes the slow one, and fixing the code doesn't fix the rows already stored. Build tokens from random bytes, never from the password.
- Know bcrypt's 72-byte limit. Reject longer input (Go does this for you), or use Argon2id. Don't feed bcrypt concatenations of other fields, as Okta's cache did. OWASP also calls pre-hashing for bcrypt dangerous. If you must, use base64 of an HMAC keyed with a secret pepper: base64 avoids NUL bytes that cut the input short, and the key stops *password shucking* (testing hashes leaked from other sites directly). A plain `bcrypt(sha256(password))` is open to both.
- Compare with the library's `verify` function, which is constant-time, not with `==` on hex strings.
- Optionally add a **pepper**: a secret key kept outside the database (in a vault or HSM) and mixed in with HMAC, so a database-only leak can't be cracked at all. It complements a slow hash; it doesn't replace one.
- Rate-limit and monitor login attempts and support MFA. Slow hashing protects leaked hashes offline; online guessing needs its own defences, and a high work factor means login is CPU-heavy, so bound concurrent hashing to avoid making it a denial-of-service lever.

## Quiz
Q: A colleague stores `sha256(salt + password)` with a random salt per user. Why isn't that good enough?
- [ ] The salt has to be secret, and it is stored in the same row
- [ ] SHA-256 has known collisions, so two passwords could match
- [ ] The salt should be appended to the password, not prepended
- [x] SHA-256 is fast, so an attacker can still test billions of guesses per second against each hash
> The salt does its job: no ready-made tables, and each account must be attacked separately. It isn't meant to be secret, and its position doesn't matter here. No practical SHA-256 collision is known, and collisions aren't how passwords are cracked anyway; guessing is. What's missing is a work factor that makes each guess expensive.

Q: Two users both chose `Summer2026!`, and the database stores unsalted SHA-1. What does an attacker learn from the leaked table before cracking anything?
- [ ] Nothing, hashes look random
- [x] That the two accounts share a password, so cracking one cracks both
- [ ] How long the password is
- [ ] That the password contains a digit and a symbol
> The same input always gives the same hash, so matching rows give the pair away. Attackers sort by frequency and start with the most popular hash. Length and character types don't show: SHA-1 output is always 160 bits, whether you hash one letter or a novel.

Q: A site stores passwords with bcrypt at cost 12. For its "remember me" feature it also stores `md5(username + password)` in another column. The table leaks. How well protected are the passwords?
- [x] As well as MD5 protects them, because the attacker cracks the easier column
- [ ] As well as bcrypt protects them, because the login only checks bcrypt
- [ ] Better than with bcrypt alone, because there are two hashes to crack
- [ ] Fully, because the username acts as a salt for the MD5
> Attackers don't care which column your login code reads. This is roughly what happened to Ashley Madison. The username does make each MD5 different, but MD5 stays fast, so each account still falls to billions of guesses per second. Remember-me tokens should be random bytes with no connection to the password.

Q: A login cache uses the key `bcrypt(userId + username + password)`. Why could someone log in to an account with a 60-character username using any password, once the cache was warm and being used?
- [ ] bcrypt can't handle usernames with special characters
- [ ] The cache key had no salt
- [x] bcrypt only reads the first 72 bytes, so the password was never hashed at all
- [ ] bcrypt's cost was too low, so the attacker could crack the key
> This is the 2024 Okta case (MFA also had to be off, and the cache was consulted when the AD/LDAP agent was unreachable). The user ID and username filled all 72 bytes, so the key was the same whatever password was typed. No cracking needed, which makes the cost irrelevant. Give bcrypt only the password and reject anything over 72 bytes, or use Argon2id.

Q: Your app has used PBKDF2 with 10,000 iterations for years, and each stored hash records its own iteration count. You raise the setting to 600,000. What happens to existing users' hashes?
- [ ] They are upgraded automatically, because the setting is global
- [x] They stay at 10,000 iterations until each user logs in and you re-hash the password
- [ ] They stop verifying, so every user has to reset their password
- [ ] You can run the missing 590,000 iterations on the stored hashes overnight
> Old hashes still verify, because each one says how it was made, but they stay weak. Continuing where the old hash stopped doesn't work: PBKDF2's output combines all the iterations, and the value needed to carry on isn't stored. Check for outdated parameters at login (`check_needs_rehash`, `upgradeEncoding`) and re-hash while you have the password. For accounts that never log in, wrap the old hash in the new function.

Q: What is a pepper, and where should it live?
- [ ] A second salt, stored in another column of the users table
- [ ] A fixed string in the source code, added so that SHA-256 becomes safe
- [x] A secret key mixed into every hash and kept outside the database, for example in a vault or HSM
- [ ] A random value per user that is thrown away after hashing
> A pepper only helps if whoever stole the database didn't get the key as well, so a column in the same table defeats the purpose, and source code tends to leak too. Throw the value away and you can't verify a login either. It's seasoning on top of Argon2id or bcrypt, not a substitute for them.
