<!--
  Sources:
  https://cwe.mitre.org/data/definitions/347.html
  https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries
  https://github.com/advisories/GHSA-hjrf-2m68-5959 (jsonwebtoken, CVE-2022-23541)
  https://github.com/advisories/GHSA-f67f-6cw9-8mq4 (Hono, CVE-2026-22817)
  https://pentesterlab.com/blog/cve-2026-23993-harbourjwt-unknown-alg-jwt-bypass
  https://github.com/matteobaccan/HarbourJwt (HarbourJwt is a library for the Harbour/xBase language)
  https://i.blackhat.com/BH-US-23/Presentations/US-23-Tervoort-Three-New-Attacks-Against-JSON-Web-Tokens-whitepaper.pdf
  https://datatracker.ietf.org/doc/html/rfc8725 (JWT Best Current Practices)
  https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html
-->
# CWE-347
order: 28
name: Improper Verification of Cryptographic Signature
short: JWT Signature Verification
category: Access Control

## Summary
A JSON Web Token (JWT) is three base64url parts: `header.payload.signature`. The header says which algorithm signed it (`"alg": "RS256"`), the payload holds the claims (`"sub": "42", "role": "user"`), and the signature is the only thing that stops anyone from editing the payload. Anyone can decode a JWT and read it, so the server's whole job is to *verify* it, and that is where this weakness lives. It shows up in a few recurring shapes: **not verifying at all** (`decode` instead of `verify`, or `verify_signature: False` "because the gateway already checked it"); **letting the token pick the algorithm**, so a server that holds an RSA *public* key can be fed an `HS256` token HMAC-signed with that public key (*algorithm confusion*); **accepting `alg: none`** or an unknown algorithm that silently yields an empty signature; and **trusting a key the token brought with it** (an embedded `jwk` header or a `jku` URL). Walk-through of algorithm confusion: the API verifies RS256 tokens with `auth_public.pem`, which is public by design (it is often served at `/.well-known/jwks.json`). The attacker writes `{"alg":"HS256"}` plus `{"sub":"1","role":"admin"}`, computes `HMAC-SHA256(public_key_bytes, header.payload)`, and sends it. The server reads `alg`, picks HMAC, uses its only key (the public key) as the HMAC secret, gets the same value, and logs the attacker in as user 1.

## Impact
A forged token is a skeleton key: the attacker chooses their own user ID, role, tenant and expiry, and every service that trusts the token believes them. Nothing about the request looks unusual, and there's no password to brute-force. In 2015 Tim McLean showed that several popular JWT libraries for Node.js, Python, PHP and others accepted `alg: none` and allowed RS256/HS256 confusion. The bug class has kept coming back since: `jsonwebtoken` for Node fixed another confusion case in 2022 (CVE-2022-23541); in January 2026 the Hono web framework's JWK middleware let the token's header `alg` drive verification when the key didn't pin one (CVE-2026-22817, fixed in 4.11.4 by making `alg` mandatory); and the same month HarbourJwt, a JWT library for the Harbour programming language, was found to return an empty expected signature for any unrecognized `alg`, so a token with a made-up algorithm and an empty signature passed (CVE-2026-23993). At Black Hat USA 2023, Tom Tervoort presented new attacks that allowed full token forgery in several libraries, including *sign/encrypt confusion*: a library that accepts both signed (JWS) and encrypted (JWE) tokens can treat a token the attacker simply encrypted with the server's public key as if it had been signed.

## Prevention
- Always *verify*, never just *decode*, before trusting any claim. Check every token at every service that relies on it: "the gateway checked it" fails as soon as someone reaches the service directly.
- Pin the algorithm on the server (`algorithms=["RS256"]`, `ValidAlgorithms`, `JWSVerificationKeySelector(RS256, …)`). Never let the token's `alg` header choose the verifier, and never accept `none`.
- Bind each key to one algorithm, and keep keys typed: an RSA public key object can't silently become an HMAC secret.
- Take keys only from trusted configuration (your issuer's JWKS URL, a local key file). Ignore `jwk`, `jku` and `x5u` headers unless they match a strict allowlist.
- Treat "unknown algorithm", "missing key" and "empty signature" as hard failures. Fail closed instead of returning an empty or default value.
- After the signature, validate the claims: `exp`, `nbf`, `iss` and `aud` (so a token issued for another API isn't accepted here).
- Use a maintained library through its high-level verify API, keep it patched, and add tests that send `alg: none`, an HS256 token signed with your public key, and a token with an embedded `jwk`, then assert each is rejected.

## Quiz
Q: An API verifies RS256 tokens with an RSA public key. Why can an attacker forge tokens if the server lets the token's `alg` header pick the algorithm?
- [ ] They can factor the RSA modulus if the token says `HS256`
- [x] They send `alg: HS256` and sign with the public key as the HMAC secret; the server does the same HMAC with the same public key and gets a match
- [ ] Because RS256 signatures are not checked when the payload is small
> HMAC is symmetric: whoever knows the key can create a valid tag. The RSA public key is meant to be public, so when the server uses it as an HMAC secret, everyone has that secret. The fix is to pin `RS256` on the server.

Q: A microservice behind an API gateway calls `jwt.decode(token, options={"verify_signature": False})` because "the gateway already verified it". What is the problem?
- [ ] None, as long as the gateway uses HTTPS
- [x] Any request that reaches the service without passing through the gateway (internal network, misrouted path, SSRF, a second ingress) can carry a hand-written token that is trusted as-is
- [ ] Only the expiry is skipped; the signature is still checked
> Unverified claims are just attacker input. Defence in depth means each service verifies the tokens it relies on. It's cheap, and the public key or JWKS can be cached.

Q: A token arrives with a `jwk` header containing an RSA public key, and the server verifies the signature with that key. What has been verified?
- [ ] That the token came from the identity provider
- [x] Only that whoever made the token also holds the matching private key, which is the attacker
- [ ] That the token has not expired
> A token can't vouch for itself. The verification key has to come from somewhere the attacker doesn't control: configuration or your issuer's JWKS endpoint.

Q: A hand-written verifier computes the expected signature with a `switch` on `alg` and returns `""` for algorithms it doesn't know, then compares it to the token's signature. How is it bypassed?
- [ ] By sending a very long signature to overflow the comparison
- [x] By sending `alg: "foo"` (or `none`) with an empty signature: `""` equals `""`
- [ ] It can't be, because the comparison is constant-time
> This is the HarbourJwt bug (CVE-2026-23993). Constant-time comparison stops timing leaks; it doesn't help when both sides are empty. Unknown algorithms and empty signatures must be errors.

Q: The signature checks out with the correct key and algorithm. What else must the server check before trusting the token?
- [ ] Nothing; a valid signature means the token is valid
- [x] `exp`/`nbf` (time window), `iss` (who issued it) and `aud` (that it was issued for *this* API)
- [ ] That the payload is valid JSON
> A genuine token can still be expired, or genuinely issued for a different service that shares the same identity provider. Without an `aud` check, a token for the low-risk "newsletter" app works on the "payments" API.
