<!--
  Sources:
  https://cwe.mitre.org/data/definitions/323.html (Reusing a Nonce, Key Pair in Encryption)
  https://csrc.nist.gov/pubs/sp/800/38/d/final (NIST SP 800-38D, GCM: IV uniqueness requirement; random 96-bit IVs limited to 2^32 invocations per key)
  https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/800-38-series-drafts/gcm/joux_comments.pdf (Joux, "Authentication Failures in NIST version of GCM": the "forbidden attack", recovering the GHASH key H from a repeated nonce)
  https://www.blackhat.com/docs/us-16/materials/us-16-Devlin-Nonce-Disrespecting-Adversaries-Practical-Forgery-Attacks-On-GCM-In-TLS-wp.pdf (Böck, Zauner, Devlin, Somorovsky, Jovanovic, Black Hat USA 2016 / WOOT 2016: HTTPS servers repeating GCM nonces, tens of thousands using random nonces; forged content injected into pages)
  https://osv.dev/vulnerability/GHSA-9f3f-wv7r-qc8r (CVE-2026-26014, Pion DTLS: random AES-GCM nonces, fixed in v3.1.1 / v3.0.11 by using the record sequence number as the explicit nonce, per RFC 9325)
  https://www.rfc-editor.org/rfc/rfc9325 (BCP 195: TLS 1.2 GCM nonce guidance)
  https://www.rfc-editor.org/rfc/rfc8452 (AES-GCM-SIV, nonce-misuse-resistant AEAD)
  https://cryptography.io/en/latest/hazmat/primitives/aead/ ("NEVER REUSE A NONCE with a key")
  https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce (Go 1.24+: GCM that generates and prepends a random nonce itself)
  https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm
  https://nodejs.org/api/crypto.html#cryptocreatecipherivalgorithm-key-iv-options
  https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
  https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction (caller supplies the nonce; 192-bit nonces may be random via randombytes_buf)
  https://github.com/jedisct1/libsodium/blob/master/src/libsodium/include/sodium/crypto_secretstream_xchacha20poly1305.h (secretstream state holds and advances the nonce itself)
  https://github.com/pyca/cryptography/blob/main/docs/hazmat/primitives/aead.rst (no XChaCha20Poly1305; ChaCha20Poly1305 takes a 12-byte nonce)
  https://github.com/pyca/pynacl/blob/main/src/nacl/bindings/__init__.py (crypto_aead_xchacha20poly1305_ietf_encrypt binding)
  https://github.com/openjdk/jdk/blob/master/src/java.base/share/classes/com/sun/crypto/provider/GaloisCounterMode.java (rejects only the previous key/IV pair of the same Cipher)
  https://codeql.github.com/codeql-query-help/java/java-static-initialization-vector/ and https://github.com/semgrep/semgrep-rules/blob/develop/java/lang/security/audit/crypto/gcm-nonce-reuse.yaml
  Search inspiration (Dec 2026): several 2026 advisories for repeated or wrapped AES-GCM nonces in DTLS/TLS stacks and embedded secure storage.
  https://github.com/shakevsky/keybuster/blob/main/writeup.md (the researchers' own write-up of the Samsung Keymaster attack: caller-supplied KM_TAG_EKEY_BLOB_IV, deterministic salt on the Galaxy S9, the XOR recovery, privileged attacker, downgrade to v15 blobs on S10/S20/S21; read in full)
  https://www.usenix.org/system/files/sec22-shakevsky.pdf (Shakevsky, Ronen, Wool, "Trust Dies in Darkness", USENIX Security 2022: reported May 2021, CVE-2021-25444 assigned August 2021)
  https://iacr.org/submit/files/slides/2022/rwc/rwc2022/58/slides.pdf (Samsung's fix removed the option to supply a custom IV)
  https://nvd.nist.gov/vuln/detail/CVE-2021-25444 and https://thehackernews.com/2022/02/100-million-samsung-galaxy-phones.html (CVE-2021-25490, the downgrade attack)
  Checked by running (Dec 2026, Python cryptography): recovering a second token from a repeated key and nonce, and identical output for identical input.
-->
# CWE-323
order: 43
name: Reusing a Nonce, Key Pair in Encryption
short: Nonce Reuse (AES-GCM)
category: Cryptography

## Summary
Picture a spy with a notepad. Every page is filled with random noise. To send a message, the spy mixes it with the noise on a fresh page, writes the page number on the envelope, and burns the page. Anyone may read the page number. What the spy must never do is use the same page twice.

AES-GCM and ChaCha20-Poly1305, the ciphers you are most likely to meet today, work much like that. The secret **key** is the notepad. The **nonce** ("number used once", also called the IV) is the page number: it isn't secret, and it is normally stored right next to the ciphertext. Together they produce a stream of noise, the *keystream*, which is combined with your message using XOR. The one hard rule: **under a given key, never use a nonce twice.** The clue is in the name, and people still miss it.

Here is why, with a single byte. XOR undoes itself: apply the same value twice and you are back where you started. Say the keystream byte is `3C`. Mallory's letter `M` (`4D`) is stored as `71`, and Alice's `A` (`41`) is stored as `7D`. Mallory knows their own letter, so they compute `71 XOR 4D` and get the keystream, `3C`. Then `7D XOR 3C` gives `41`: Alice's `A`. Nobody broke AES. Nobody even bothered it.

Walk-through: a service encrypts each user's API token before storing it, with `NONCE = os.urandom(12)` at the top of the module. It is properly random, and it is drawn *once*, when the program starts. Mallory opens an account, so they know their own token. When a backup of the table leaks, they XOR their encrypted token with the real one to get the keystream, and XOR that with every other row. Out come the other users' tokens, as far as the length of Mallory's own reaches.

It gets worse. GCM also adds a **tag**, a tamper-proof seal computed with a secret value called `H`. Two different messages sealed with the same key and nonce give an attacker enough to work out `H` with algebra (Antoine Joux described this "forbidden attack" in 2006). With `H` they can **forge** messages that your code accepts as genuine, still without knowing the key.

The bug hides well because everything works. Data encrypts, data decrypts, tests are green. The usual causes are small: a nonce made once at start-up, one kept in configuration, one that is all zeros because nobody filled it in, one built from a record ID or a timestamp, or a counter that goes back to zero after a restart.

## Impact
A repeated nonce breaks both promises of authenticated encryption. **Secrecy**: an attacker who knows one message can read the other, and even with two unknown messages, guesswork and statistics often recover both. **Integrity**: with the recovered `H` they can forge cookies, tokens or session data that pass the check, such as one that says `"role":"admin"`.

A real incident: **Samsung's Galaxy phones** keep apps' most important keys in a walled-off part of the processor, where even someone who controls Android shouldn't be able to read them. Each key leaves that vault only as an AES-GCM encrypted package. In work published in 2022, researchers at Tel Aviv University found that whoever asked for a package could also *choose its IV*. On the Galaxy S9, an app's packages were all encrypted with the same key too. So an attacker with high privileges on the phone could take a package holding a secret key, ask the vault to wrap a key they already knew with the same IV, and XOR the two. Out fell the secret. The vault door was fine; the clerk just did whatever was written on the form. Samsung fixed it by no longer accepting an IV from the caller (CVE-2021-25444). Newer models used a safer package format, but could be talked into using the old one, which needed a second fix (CVE-2021-25490).

It keeps happening elsewhere. Research presented at Black Hat USA 2016 found HTTPS servers on the internet repeating GCM nonces, and showed how to inject content into their pages. In 2026 the Go library Pion DTLS was found to pick its nonces at random instead of using the message's sequence number, which risks a repeat in long sessions (CVE-2026-26014).

## Prevention
- Generate a **fresh nonce for every single encryption call**, inside the function that encrypts, and store it alongside the ciphertext (prepending it is the usual layout). Never at module load, in a constructor, in configuration or as a constant.
- For a random nonce, use the platform CSPRNG and the cipher's full nonce size (96 bits for AES-GCM). NIST SP 800-38D caps random 96-bit nonces at 2^32 messages per key; rotate the key well before that, or use a cipher with a longer nonce such as XChaCha20-Poly1305 (192-bit) where random nonces are safe for practically any volume.
- If you use a counter instead, it must be unique for the key's whole lifetime: persisted across restarts and never shared by two processes or servers using the same key. In practice that is hard, so prefer random nonces unless a protocol (like TLS's record sequence number) already gives you a guaranteed-unique counter.
- Don't derive nonces from data: record IDs, user IDs, timestamps and hashes of the plaintext all repeat when the same record is re-encrypted or two events happen at once.
- Prefer high-level APIs that manage nonces for you: Tink's AEAD, Fernet in Python, Go's `cipher.NewGCMWithRandomNonce`, or libsodium's `crypto_secretstream_xchacha20poly1305`. libsodium's one-shot functions (`crypto_aead_xchacha20poly1305_ietf_encrypt`, `crypto_secretbox_easy`) still take a nonce from you, but their 192-bit nonces make a fresh `randombytes_buf` nonce for every message safe. Where repeated nonces can't be ruled out, use a nonce-misuse-resistant mode such as AES-GCM-SIV (RFC 8452).
- Review and test for it: grep for nonce/IV variables defined outside the encrypt function, write a unit test that encrypts the same plaintext twice and asserts the ciphertexts differ, and use static analysis rules for static or hard-coded IVs (CodeQL, Semgrep and SonarQube have them), knowing they mostly catch constants and won't see a random nonce drawn once and reused.

## Quiz
Q: Two messages were encrypted with AES-GCM using the same key and the same nonce. The attacker knows the first message. What can they do with the second ciphertext?
- [ ] Nothing: without the key, AES ciphertext reveals nothing
- [x] XOR the two ciphertexts and the known message together to read the second message
- [ ] Compute the AES key from the known message, then decrypt normally
- [ ] Only learn whether the two messages are the same length
> The same key and nonce produce the same keystream, and XOR makes it cancel out: `C1 XOR C2 = P1 XOR P2`. Know `P1` and you have `P2`, as far as the shorter message reaches. The key stays safe, which is little comfort when nobody needs it. Lengths are visible even when nonces are used correctly.

Q: Besides revealing messages, what else does a repeated GCM nonce give an attacker?
- [ ] The AES key itself, so everything ever encrypted with it is readable
- [ ] Nothing: the authentication tag still blocks any tampering
- [ ] The ability to replay old messages, but not to create new ones
- [x] Enough to work out GCM's authentication secret `H` and forge messages that pass the tag check
> This is Joux's "forbidden attack": two tags made with one nonce let the attacker solve for `H`, the value behind every tag under that key. So the tag, which many people expect to be the safety net, falls with the same mistake. The AES key is not revealed, and messages under other, unrepeated nonces stay unreadable. Replaying an old message needs no nonce bug at all.

Q: Which nonce strategy is safe for AES-GCM?
- [x] 12 random bytes from a secure generator, made inside every `encrypt()` call and stored with the ciphertext
- [ ] `NONCE = os.urandom(12)` at the top of the module, used by every `encrypt()` call
- [ ] The first 12 bytes of `sha256(record_id)`
- [ ] A counter kept in memory that starts at 0 when the process starts
> The question is never "is it random?" but "can it repeat?". The module-level nonce is beautifully random and used for everything. The hash is the same each time the same record is saved. The in-memory counter starts over after every restart, and two servers sharing a key both count 1, 2, 3. A counter *can* be safe, but only if it survives restarts and is never shared.

Q: Your service encrypts billions of small messages under one AES-GCM key, with a fresh random 96-bit nonce each time. What should you do?
- [ ] Nothing: 2^96 possible nonces can't run out
- [ ] Encrypt the nonces too, so attackers can't spot a repeat
- [x] Change the key well before 2^32 messages, or use XChaCha20-Poly1305 with its 192-bit nonce
- [ ] Use a longer authentication tag
> They don't have to run out, they only have to collide. It is the birthday paradox: 23 people are enough for a likely shared birthday, although there are 365 days. NIST therefore stops random 96-bit nonces at 2^32 messages per key, about 4.3 billion. Hiding the nonce doesn't undo a repeat: matching keystreams still cancel out. A longer tag doesn't change the nonce. With 192 bits, random collisions are no longer a practical concern.

Q: A unit test encrypts the same text twice with your AES-GCM function and gets two identical results. What does that tell you?
- [ ] All is well: same key, same input, same output
- [x] The nonce is being reused, because a fresh one would make the results differ
- [ ] The key is too short
- [ ] The test ran too fast: a second later, the results would differ
> Consistency is a virtue in most functions and a fire alarm in this one. The key and the text were supposed to be the same; the nonce was the one thing that should have changed. If waiting a second does "fix" it, your nonce comes from the clock, and any two messages in the same second will collide. Keep this test: assert that the results *differ*, and it catches the bug in two lines.
