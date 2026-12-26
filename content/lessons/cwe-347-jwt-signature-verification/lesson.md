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
  Sources for the incident in Impact (Auth0 Authentication API, 2019):
  https://auth0.com/blog/insomnia-security-disclosure/ (reported 31 July 2019 by Insomnia Security during a penetration test for an Auth0 customer; legacy code path, small subset of endpoints; fix verified the same day)
  https://insomniasec.com/blog/auth0-jwt-validation-bypass (case-sensitive filter on alg "none", bypassed with "nonE"; forged token used to enrol an attacker-controlled TOTP device, bypassing MFA; victim's user ID needed)
  https://news.ycombinator.com/item?id=22890604 ("Auth0 JWT Auth Bypass: Case-Sensitive Blacklisting Is Harmful")
-->
# CWE-347
order: 28
name: Improper Verification of Cryptographic Signature
short: JWT Signature Verification
category: Access Control

## Summary
A JSON Web Token (JWT) is the permission slip a server hands you after you log in: three base64url chunks glued together with dots, `header.payload.signature`. Decode the middle chunk and you'll read something like `{"sub":"42","role":"user","exp":1767225600}`. That isn't a secret. Base64 is packaging, not a padlock, so anyone can read the payload and anyone can rewrite it. The only thing that keeps `"role":"user"` from becoming `"role":"admin"` is the signature, a cryptographic seal that only the issuer's key can produce. This weakness is a server that checks that seal badly, or not at all. Picture a bouncer who checks that your wristband has *a* stamp, without looking at whose stamp it is.

A walk-through of the most famous version, *algorithm confusion*. The API expects RS256 tokens: the login server signs them with its private RSA key, and the API checks them with the matching public key, `auth_public.pem`. That key is public by design, and often served at `/.well-known/jwks.json` for anyone to download. The flaw is that the verifier lets the token's own header choose the algorithm. Mallory downloads the public key and builds a token with the header `{"alg":"HS256"}` and the payload `{"sub":"1","role":"admin"}`. HS256 is HMAC, a *shared-secret* algorithm: anyone who has the key can sign. So she computes `HMAC-SHA256(public_key_bytes, header.payload)` and sends it. The server reads `"alg":"HS256"`, switches to HMAC, uses the only key it has (the public one), computes the same value, and welcomes user 1, admin. Mallory didn't crack anything. She told the lock which kind of key to expect, and the key she used was the one taped to the front door.

The other usual suspects share one theme: the token gets a say in how it's checked. **No check at all**: `decode` instead of `verify`, or `verify_signature: False` "because the gateway already checked it". **`alg: none`**: an officially unsigned token that some verifiers accept, or an algorithm the verifier doesn't recognise, so it quietly expects an empty signature. **A key the token brought along**: an embedded `jwk` header or a `jku` URL telling the server which key to verify with. That's like accepting an ID card because it comes with a note saying "this ID is genuine, signed, the ID".

## Impact
A forged token is a skeleton key the attacker cuts for themselves. They pick the user ID, role, tenant and expiry (the year 2099 is a popular choice), and every service that trusts the token goes along with it. There's no password to guess, no failed logins in the logs and nothing unusual about the request.

The bug class refuses to die. In 2015 Tim McLean found that several popular JWT libraries for Node.js, Python, PHP and others accepted `alg: none` and allowed RS256/HS256 confusion. In 2022 `jsonwebtoken` for Node fixed another confusion case (CVE-2022-23541). In January 2026, the Hono web framework's JWK middleware let the token's `alg` drive verification when the key didn't pin one (CVE-2026-22817, fixed in 4.11.4). That same month, HarbourJwt, a library for the Harbour language, turned out to return an empty expected signature for any algorithm it didn't know, so a made-up `alg` with an empty signature passed (CVE-2026-23993). And at Black Hat USA 2023, Tom Tervoort showed *sign/encrypt confusion*: a library that accepts both signed (JWS) and encrypted (JWE) tokens can treat a token the attacker merely *encrypted* with the server's public key as if it had been *signed*.

A real incident: on 31 July 2019, while doing a penetration test for an Auth0 customer, Insomnia Security reported that tokens sent to Auth0's Authentication API could be forged. The API did try to reject `alg: none`, but the filter was case-sensitive, so a token claiming `"alg": "nonE"` slipped past it and was still treated as unsigned. An attacker who already had a victim's password (and their Auth0 user ID) could use a forged token to enrol their own authenticator app as the victim's second factor, which reduces MFA to a formality. Auth0 said the bug sat in a legacy code path that affected a small subset of endpoints, and verified its fix the same day. The moral fits on a sticky note: block-lists lose to the Shift key. Allow exactly the algorithm you issue, and reject everything else.

## Prevention
- Always *verify*, never just *decode*, before trusting any claim. Check every token at every service that relies on it: "the gateway checked it" stops being true the moment someone reaches the service directly.
- Pin the algorithm on the server (`algorithms=["RS256"]`, `ValidAlgorithms`, `JWSVerificationKeySelector(RS256, …)`). Never let the token's `alg` header choose the verifier, and never accept `none`, in any capitalisation.
- Bind each key to one algorithm, and keep keys typed: an RSA public key object can't silently become an HMAC secret.
- Take keys only from trusted configuration (your issuer's JWKS URL, a local key file). Ignore `jwk`, `jku` and `x5u` headers unless they match a strict allow-list.
- Treat "unknown algorithm", "missing key" and "empty signature" as hard failures. Fail closed instead of returning an empty or default value.
- After the signature, validate the claims: `exp`, `nbf`, `iss` and `aud` (so a token issued for another API isn't accepted here).
- Use a maintained library through its high-level verify API, keep it patched, and add tests that send `alg: none` (and `nonE`), an HS256 token signed with your public key, and a token with an embedded `jwk`, then check that each one is rejected.

## Quiz
Q: An API verifies RS256 tokens with an RSA public key, but lets the token's `alg` header pick the algorithm. How does an attacker forge a token?
- [ ] They factor the RSA modulus, which becomes feasible once the token says `HS256`
- [ ] They remove the signature part; RS256 verifiers skip the check when it's missing
- [x] They set `alg: HS256` and HMAC-sign the token with the public key as the secret; the server repeats the HMAC with the same key and gets a match
- [ ] They can't: without the private key, no valid token can be made
> HMAC is symmetric, so whoever knows the key can sign, and the public key is, well, public. Nothing about RSA gets weaker: no factoring is involved, which is why this attack is so cheap. A missing signature is a different bug, and RS256 verifiers reject it. "Only the private key can sign" holds for RS256 only as long as the server insists on RS256. Pin the algorithm on the server.

Q: A microservice behind an API gateway calls `jwt.decode(token, options={"verify_signature": False})` because "the gateway already verified it". What's the problem?
- [x] Any request that reaches the service without going through the gateway (an internal caller, a second ingress, SSRF) can carry a hand-written token that's trusted as-is
- [ ] None, as long as the gateway and the service talk over HTTPS
- [ ] Only the expiry check is skipped; the signature is still verified
- [ ] None, because a token has to be base64url-encoded, which attackers can't easily fake
> Unverified claims are just attacker input with extra steps. HTTPS protects the connection, not the claims inside it. `verify_signature: False` skips the signature *and* the checks that depend on it, so nothing is verified at all. And base64url is an encoding anyone can produce in one line. Each service should verify the tokens it relies on; it's cheap, and the keys can be cached.

Q: A token arrives with a `jwk` header containing an RSA public key, and the server checks the signature with that key. What has actually been proven?
- [ ] That the token came from your identity provider
- [ ] That the token hasn't expired
- [ ] That nobody changed the token in transit, so its claims can be trusted
- [x] Only that whoever made the token holds the matching private key, which could simply be the attacker
> A token can't vouch for itself. The attacker generates their own key pair, signs whatever they like and attaches the public half, so the check passes without saying anything about who issued the token. Expiry is a separate claim check. "Not changed in transit" is true but useless when the sender is the attacker. Verification keys must come from somewhere the attacker doesn't control: configuration, or your issuer's JWKS endpoint.

Q: A verifier rejects tokens whose `alg` equals `"none"`, and otherwise uses the algorithm the token names. Which header gets past it?
- [ ] `"alg": "RS256"` with a signature made by your real private key
- [x] `"alg": "nonE"` with an empty signature, if any later code compares the name without regard to case or treats unknown names as unsigned
- [ ] `"alg": "HS256"` signed with a random secret the attacker made up
- [ ] `"alg": "none"` sent twice in the same header
> This is the 2019 Auth0 bug: the filter blocked `none` but not `nonE`, and the code behind it still treated the token as unsigned. HarbourJwt's 2026 bug is a cousin: unknown algorithms produced an empty expected signature, so `""` equalled `""`. A genuinely signed RS256 token isn't an attack. A made-up HMAC secret produces a signature the server can't match. Duplicate JSON keys are a real parser trick, but here the value is still exactly `none`, so this filter catches it. Use an allow-list of the one algorithm you issue.

Q: The signature checks out, with the right key and the right algorithm. What else must the server check before trusting the token?
- [ ] Nothing: a valid signature means a valid token
- [ ] That the payload is valid JSON, since that proves it wasn't tampered with
- [x] `exp` and `nbf` (the time window), `iss` (who issued it) and `aud` (that it was issued for *this* API)
- [ ] That the token is shorter than 8 KB, since longer tokens are always forged
> A genuine token can still be expired, or genuinely issued for a different service that uses the same identity provider. Without an `aud` check, a token for the low-risk "newsletter" app works on the "payments" API. Valid JSON proves nothing about who wrote it, and the signature already covers tampering. A size limit is sensible to stop resource abuse, but it doesn't make anything trustworthy.
