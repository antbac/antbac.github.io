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
  Online poker incident (1999, Arkin, Hill, Marks, Schmid, Walls and McGraw, "How We Learned to Cheat at Online Poker"): https://gwern.net/doc/cs/cryptography/2006-arkin.pdf, https://www.datamation.com/applications/how-to-cheat-at-online-poker-a-study-in-software-security/, https://diswww.mit.edu/menelaus/bt/11717 (Bugtraq copy: 86,400,000 ms per day as seeds, code published in the FAQ, clock sync), https://diswww.mit.edu/menelaus/cpunks/117666 (press release, 1 Sep 1999)
  Restart walk-through: checked by running the C example against glibc (seed found among 3,600 candidates in about 3 ms). java.util.Random: state recovered from two nextInt() outputs with 65,536 tries on a current JDK.
  Search inspiration (Dec 2026): several 2026 GitHub advisories tagged CWE-330/CWE-338 for tokens and API keys built from Math.random().
-->
# CWE-338
order: 34
name: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)
short: Weak Random Tokens (PRNG)
category: Cryptography

## Summary
Much of security comes down to "pick something nobody can guess": session IDs, password-reset links, API keys, invitation links, one-time codes, encryption keys. Computers are terrible at being spontaneous, so they fake it with a random number generator, and there are two very different kinds. The **fast** kind is the one you get by default: `Math.random()`, Python's `random`, `java.util.Random`, .NET's `System.Random`, Go's `math/rand`, C's `rand()`. It is built for games, simulations and shuffling playlists. The **cryptographically secure** kind (a CSPRNG) is seeded by the operating system and designed so that seeing any number of outputs tells you nothing about the next one. This weakness is using the first kind for the second kind's job.

A fast generator is like a very long playlist on shuffle. It sounds random, but the order was fixed the moment you pressed play. The starting point is called the **seed**, and the generator's current position in the playlist is its **state**. Learn either one and you can hum every song that comes next. Attackers have two ways to do that.

**Guess the seed.** A server runs `srand(time(NULL))` when it starts, then builds session IDs with `rand()`. Mallory knows it restarted at some point between 09:00 and 10:00 (the status page kindly said so), and she has one early session ID: her own. An hour has 3,600 seconds, so there are only 3,600 possible seeds. She generates the IDs for each seed until one matches hers. On an ordinary laptop that takes a few *milliseconds*. Now her copy of the generator is in step with the server's, and it prints everyone else's session IDs too.

**Work out the state.** No clock needed here, just samples. A fast generator doesn't try to hide its state, so its outputs give it away. With `java.util.Random`, two `nextInt()` results and 65,536 quick tries are enough. Python's Mersenne Twister gives in after 624 consecutive 32-bit outputs, and needs more if each output shows only a few bits. V8's `Math.random()` falls to a handful of outputs and an equation solver. So if reset tokens come from `Math.random()`, Mallory requests a few resets for *her own* account, reads the tokens in her own mailbox, works out the state, and then requests a reset for the victim. She never sees the victim's inbox. She doesn't need to: she already knows what the email says.

## Impact
Whoever can predict your "random" values owns whatever they protect. Predicted reset or magic-login tokens mean **account takeover**. Predicted session IDs mean **session hijacking**. API keys, invitation links, CSRF tokens, OAuth `state` values and one-time codes go the same way, and if the weak generator produced an encryption key, IV or nonce, the encryption can fall with it. Length doesn't save you: a 64-character token from a predictable generator is just a longer way to write down a small secret.

A real incident, with cards: in 1999, researchers at Reliable Software Technologies looked at the online Texas Hold'em software from ASF Software. The company had published its shuffling code in an FAQ to show players how fair the game was. The code seeded its generator from the clock, using the number of milliseconds since midnight. A deck of 52 cards can be ordered in about 8 × 10^67 ways, but a day has only 86,400,000 milliseconds, so the site could only ever deal that many different decks. By syncing their clock with the server's, the researchers cut the candidates to around 200,000, few enough to check during a hand. Their program then showed everyone's cards, the cards still to come, and who was going to win. ASF changed the algorithm after they reported it. Publishing the code wasn't the mistake, by the way. A good generator stays unpredictable even when everyone can read its source.

The bug survives because the output *looks* random and passes every functional test; no unit test has ever failed because a token was guessable. It keeps turning up: Etherpad generated author, session and read-only pad IDs with `Math.random()` until its 3.3.0 release (GHSA-92hr-gmr6-h8cp).

## Prevention
- Use the platform CSPRNG for anything an attacker must not guess: `secrets` in Python, `crypto.randomBytes` / `crypto.randomUUID` / `crypto.getRandomValues` in JavaScript, `SecureRandom` in Java, `RandomNumberGenerator` in .NET, `crypto/rand` in Go, and `getrandom()`, `arc4random_buf()` or libsodium's `randombytes_buf()` in C/C++.
- Never seed a generator yourself for security values. A fixed seed or the current time makes the whole sequence reproducible, and mixing in a process ID or user ID only adds a few more guesses. A CSPRNG seeds itself from the OS. If you're typing the word `seed` near a token, stop typing.
- Prefer a helper that does the encoding for you (`secrets.token_urlsafe(32)`, `RandomNumberGenerator.GetString`, `crypto.randomUUID()`) over hand-rolled loops. When you do pick characters yourself, use an unbiased integer function (`secrets.choice`, `crypto.randomInt`, `RandomNumberGenerator.GetInt32`) rather than `byte % alphabet.length`, which favours some characters.
- Size tokens for the threat: at least 128 bits of entropy (16 random bytes) for session IDs, reset tokens and API keys.
- Randomness is necessary, not sufficient: make tokens single-use and short-lived, store only a hash of long-lived ones (API keys, reset tokens), compare them in constant time, and rate-limit guessing.
- Keep the fast generators for what they are good at (simulations, sampling, jitter, shuffling non-secret data) and make the difference visible: lint for `Math.random`, `random.*`, `java.util.Random`, `System.Random`, `math/rand` and `rand()` in authentication, session and token code (CodeQL, Semgrep and SonarQube all have rules for this).

## Quiz
Q: A reset token is 40 characters long, each one chosen with `Math.random()`. A colleague says "nobody can brute-force 40 characters". What's wrong with that?
- [ ] 40 characters is too short; 64 would be fine
- [ ] Nothing, as long as the token expires quickly
- [x] The attacker doesn't guess the token; they work out the generator's state from a few of their own tokens and compute it
- [ ] The token should be hashed with SHA-256 before it is emailed
> The colleague is right about brute force and wrong about the attack. All 40 characters follow from 128 bits of internal state, which leak through the outputs. A longer token comes from the same state, a short expiry doesn't help when the attacker computes the token right away, and hashing a predictable value gives a predictable hash.

Q: A C service calls `srand(time(NULL))` at startup and builds session IDs with `rand()`. The attacker has one early session ID and knows which hour the service restarted. What do they need to do?
- [x] Try the 3,600 possible seeds and see which one reproduces their ID
- [ ] Collect 624 session IDs to rebuild the generator's state
- [ ] Break into the server to read the seed from memory
- [ ] Try all 2^128 possible session IDs
> The seed is a Unix timestamp in seconds, so an hour contains 3,600 candidates, which takes milliseconds to test. The right seed then gives every other session ID. (624 outputs is the recipe for Mersenne Twister, and it's only needed when you can't guess the seed.) A 32-digit hex ID looks like 128 bits, but it holds no more surprise than the seed did.

Q: A teammate fixes a predictable token by seeding with more ingredients: `random.seed(f"{time.time()}{os.getpid()}{user_id}")`. Is it safe now?
- [ ] Yes, the attacker would need all three values
- [ ] Yes, provided the server's clock has microsecond precision
- [ ] Yes, because the seed is different for every user
- [x] No, every ingredient is known or guessable, and `random` isn't designed to resist prediction anyway
> The time can be narrowed down from the response, process IDs come from a small range, and user IDs are often visible. Different isn't the same as unpredictable: a birthday differs from person to person too, and it still makes a poor password. Drop the recipe and call `secrets.token_urlsafe(32)`.

Q: Which of these is an appropriate use of Python's `random` module?
- [ ] Generating the 6-digit code in a login confirmation email
- [x] Shuffling the order of quiz questions shown to a student
- [ ] Creating an invitation link to a private workspace
- [ ] Choosing the salt and IV for an encrypted backup
> Ask "what happens if someone predicts this?" For question order, not much. A login code or invitation link grants access to whoever has it, and salts and IVs need to be unpredictable or at least never repeat, so all of those belong to `secrets` or `os.urandom`. (Yes, this quiz could have used `random`. It doesn't even shuffle.)

Q: Why is `chars[bytes[i] % chars.length]`, with secure random bytes and a 62-character alphabet, slightly worse than `crypto.randomInt(chars.length)`?
- [ ] `%` leaks timing information about the byte
- [ ] `%` can return negative values for random bytes
- [x] 256 isn't a multiple of 62, so the first 8 characters come up a little more often than the rest
- [ ] It turns the secure bytes into predictable ones
> 256 = 4 × 62 + 8, so the first 8 characters each have five byte values that lead to them, and the others have four. This is called *modulo bias*. It is small, and nothing like using a predictable generator, but helpers such as `crypto.randomInt`, `secrets.choice` and `RandomNumberGenerator.GetInt32` avoid it for free.
