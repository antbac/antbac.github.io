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
-->
# CWE-323
order: 43
name: Reusing a Nonce, Key Pair in Encryption
short: Nonce Reuse (AES-GCM)
category: Cryptography

## Summary
Modern authenticated encryption such as AES-GCM and ChaCha20-Poly1305 takes three inputs: a secret **key**, the plaintext, and a **nonce** (a "number used once", also called the IV). The nonce does not need to be secret, and it is usually stored right next to the ciphertext, but it has one hard rule: **under a given key, a nonce must never be used twice.** GCM encrypts with AES in counter mode, which works like a stream cipher: it turns the key and nonce into a keystream and XORs it with the plaintext, so two messages encrypted with the same key and nonce get the *same* keystream. XOR the two ciphertexts together and the keystream cancels out, leaving `plaintext1 XOR plaintext2`; if the attacker knows or can guess one message (a JSON field name, an HTTP header, a fixed-format record) they read the other one directly. It gets worse: GCM's authentication tag is computed with a secret value `H` derived from the key, and two tags made with the same nonce let an attacker solve for `H` (Antoine Joux's "forbidden attack", 2006). With `H` they can **forge valid ciphertexts** that decrypt and pass authentication, without ever learning the key.

The bug hides well because the code works perfectly: everything encrypts and decrypts, and tests pass. The repeated nonce comes from small mistakes: a nonce generated once at startup and reused for every message, a constant or all-zero nonce, an IV stored in configuration, a nonce derived from a record ID or timestamp (the same record saved twice, two messages in the same second), or a counter that restarts at zero after a reboot or runs separately on each server sharing the key. Walk-through: a service encrypts each user's API token with AES-GCM before storing it, using `NONCE = os.urandom(12)` at module level. An attacker who can register an account and read their own encrypted token (from a backup, a log or a client-side cookie) knows their own plaintext, XORs it out to get the keystream, and decrypts every other user's token in the leaked table.

## Impact
A repeated nonce breaks both promises of authenticated encryption. **Confidentiality**: the attacker can recover plaintexts from pairs of ciphertexts, completely if one of them is known, and often with just statistics if both are natural text. **Integrity**: from GCM tags they can recover the authentication key and forge ciphertexts the application accepts as genuine, such as encrypted cookies, tokens or session data with values of their choosing. Research presented at Black Hat USA 2016 found HTTPS servers on the internet repeating GCM nonces and showed injecting content into pages they served; the same paper counted tens of thousands of servers using random nonces, which become risky over long connections. The class keeps returning: in 2026 Pion DTLS (Go) was found to pick AES-GCM nonces at random within a session instead of from the record sequence number (CVE-2026-26014, GHSA-9f3f-wv7r-qc8r), and other TLS stacks and embedded secure-storage services have had repeated or wrapped nonces too.

## Prevention
- Generate a **fresh nonce for every single encryption call**, inside the function that encrypts, and store it alongside the ciphertext (prepending it is the usual layout). Never at module load, in a constructor, in configuration or as a constant.
- For a random nonce, use the platform CSPRNG and the cipher's full nonce size (96 bits for AES-GCM). NIST SP 800-38D caps random 96-bit nonces at 2^32 messages per key; rotate the key well before that, or use a cipher with a longer nonce such as XChaCha20-Poly1305 (192-bit) where random nonces are safe for practically any volume.
- If you use a counter instead, it must be unique for the key's whole lifetime: persisted across restarts and never shared by two processes or servers using the same key. In practice that is hard, so prefer random nonces unless a protocol (like TLS's record sequence number) already gives you a guaranteed-unique counter.
- Don't derive nonces from data: record IDs, user IDs, timestamps and hashes of the plaintext all repeat when the same record is re-encrypted or two events happen at once.
- Prefer high-level APIs that manage nonces for you: Tink's AEAD, Fernet in Python, Go's `cipher.NewGCMWithRandomNonce`, or libsodium's `crypto_secretstream_xchacha20poly1305`. libsodium's one-shot functions (`crypto_aead_xchacha20poly1305_ietf_encrypt`, `crypto_secretbox_easy`) still take a nonce from you, but their 192-bit nonces make a fresh `randombytes_buf` nonce for every message safe. Where repeated nonces can't be ruled out, use a nonce-misuse-resistant mode such as AES-GCM-SIV (RFC 8452).
- Review and test for it: grep for nonce/IV variables defined outside the encrypt function, write a unit test that encrypts the same plaintext twice and asserts the ciphertexts differ, and use static analysis rules for static or hard-coded IVs (CodeQL, Semgrep and SonarQube have them), knowing they mostly catch constants and won't see a random nonce drawn once and reused.

## Quiz
Q: Two messages were encrypted with AES-GCM using the same key and the same nonce. The attacker knows the first plaintext. What can they do with the second ciphertext?
- [ ] Nothing: without the key, AES-GCM ciphertexts reveal nothing
- [x] XOR both ciphertexts with the known plaintext to recover the second plaintext
- [ ] Only learn that the two messages have the same length
> The same key and nonce produce the same keystream. `C1 XOR C2 = P1 XOR P2`, so knowing `P1` gives `P2` directly, with no work on the key at all.

Q: Besides revealing plaintext, what else does a repeated GCM nonce give an attacker?
- [ ] The AES key itself
- [ ] Nothing more; GCM authentication is unaffected
- [x] Enough information to recover GCM's authentication subkey `H` and forge ciphertexts that pass the tag check
> Joux's "forbidden attack" uses two tags made under the same nonce to solve for `H`. With it the attacker can produce valid tags for modified messages, so integrity is lost too, even though the AES key stays secret.

Q: Which nonce strategy is safe for AES-GCM?
- [ ] `nonce = os.urandom(12)` at module level, reused by `encrypt()`
- [ ] The first 12 bytes of `sha256(record_id)`
- [x] 12 bytes from the CSPRNG generated inside every `encrypt()` call and stored with the ciphertext
- [ ] A counter kept in memory that starts at 0 each time the process starts
> The first option is random but generated only once; the hash repeats whenever the same record is re-encrypted; the in-memory counter repeats after every restart and on every replica. Of these four, only a fresh random nonce per call (within the 2^32 message limit per key) avoids repeats; a counter is also safe, but only if it is persisted and never shared between processes.

Q: Your service encrypts billions of small messages under one AES-GCM key with random 96-bit nonces. What is the concern, and a good fix?
- [x] Random 96-bit nonces risk a collision at this volume (NIST limits them to 2^32 per key); rotate keys regularly or switch to XChaCha20-Poly1305 with its 192-bit nonce
- [ ] Random nonces must be kept secret, so encrypt them too
- [ ] Use a longer authentication tag
> By the birthday bound, repeats become likely long before 2^96 messages. Keep each key well under 2^32 encryptions, or use a cipher whose nonce is long enough that random collisions are negligible.

Q: Encrypting the same plaintext twice with your AES-GCM function returns two identical ciphertexts. What does that tell you?
- [ ] The encryption is deterministic, which is what you want for comparisons
- [x] The nonce is being reused: with a fresh nonce the outputs should always differ
- [ ] AES-GCM is working correctly, since the key didn't change
> With a unique nonce per call, the same input produces different ciphertext each time. Identical output means the key and nonce repeated, which is the bug. A two-line unit test catches it.
