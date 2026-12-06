<!--
  Sources:
  https://cwe.mitre.org/data/definitions/295.html
  https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
  https://crypto.stanford.edu/~dabo/pubs/abstracts/ssl-client-bugs.html (Georgiev et al., "The Most Dangerous Code in the World", ACM CCS 2012)
  https://dl.acm.org/doi/10.1145/2382196.2382205 (Fahl et al., "Why Eve and Mallory Love Android", ACM CCS 2012)
  https://nvd.nist.gov/vuln/detail/CVE-2014-1266 (Apple "goto fail")
  https://peps.python.org/pep-0476/ (verification on by default in Python's stdlib HTTP clients)
  https://pkg.go.dev/crypto/tls#Config (InsecureSkipVerify documentation)
  https://codeql.github.com/codeql-query-help/go/go-disabled-certificate-check/
  https://github.com/securego/gosec (rule G402: TLS InsecureSkipVerify set true)
  https://curl.se/libcurl/c/CURLOPT_SSL_VERIFYHOST.html (history of value 1; defaults 1L/2L)
  https://nodejs.org/api/tls.html (ca option replaces the default roots)
  https://www.imperialviolet.org/2014/02/22/applebug.html (goto fail: no warning from GCC or Clang with -Wall)
  https://mail.openjdk.org/pipermail/net-dev/2025-March/025984.html (java.net.http.HttpClient: no HostnameVerifier; disableHostnameVerification property is test-only)
  https://www.feedly.com/cve/cwe/295 (stream of 2025-2026 CWE-295 CVEs, e.g. CVE-2025-70043: a Node.js package disabling certificate checks in its TLS socket options)
-->
# CWE-295
order: 30
name: Improper Certificate Validation
short: Improper Certificate Validation
category: Cryptography

## Summary
HTTPS gives you three promises: nobody can read the traffic, nobody can change it, and you are really talking to the server you named. The first two only hold if the third does. Encryption to the wrong party is useless, and the *certificate check* is what keeps the third promise. A TLS client must confirm that the server's certificate chains up to a CA it trusts, is in date, and was issued for the **hostname it dialled**. Mainstream HTTP clients (`requests`, Node's `https`, Java's `HttpClient`, .NET's `HttpClient`, Go's `net/http`, libcurl) do all of this by default. Lower-level TLS APIs may not: raw OpenSSL and Java's `SSLSocket` skip the hostname check unless you ask for it. The bug is almost always a developer turning it off: `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, a Java `TrustManager` with an empty `checkServerTrusted`, or a .NET callback that returns `true`. The usual reason is innocent. An internal service uses a company CA or a self-signed certificate, the call fails with "unable to get local issuer certificate", and someone copies the first Stack Overflow answer. That line then ships to production. Walk-through: a checkout service calls `https://billing.internal.example` with verification disabled and a bearer token in the header. An attacker on the same Wi-Fi, a compromised router, or anyone who can spoof DNS inside the network answers the connection with any certificate at all, even one they made a minute ago. The client accepts it, sends the API key, and the attacker relays the request to the real server while reading and editing everything in both directions.

## Impact
A full **man-in-the-middle**: stolen credentials, API keys and session tokens; modified responses (changed prices, injected scripts, tampered software updates); and quietly forged data that downstream systems trust because "it came over TLS". It doesn't need a nation-state. Public Wi-Fi, ARP or DNS spoofing on a shared network, a malicious proxy, or one compromised host inside a flat network is enough. This class of bug is old and widespread. In 2012, *The Most Dangerous Code in the World* (Georgiev et al.) found broken validation in Amazon's EC2 Java library, Amazon's and PayPal's merchant SDKs, and several e-commerce platforms. The same year, Fahl et al. found potentially MITM-able TLS code in 1,074 of 13,500 Android apps. In 2014, Apple's "goto fail" bug (CVE-2014-1266) was a single duplicated `goto fail;` line that skipped a signature check, so iOS and macOS accepted forged servers. It still turns up: new CWE-295 CVEs are published regularly, many of them for SDKs, agents, installers and packages that ship with verification switched off.

## Prevention
- Never disable verification in shipped code. If a server's certificate fails, fix the trust, not the check. Grep for `verify=False`, `rejectUnauthorized`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `InsecureSkipVerify`, `CURLOPT_SSL_VERIFYPEER, 0`, trust-all `TrustManager`s and callbacks that return `true`, and fail CI on them (CodeQL, Semgrep and Bandit all have rules).
- For an internal or private CA, pass that CA to the client (`verify="ca.pem"`, `ca:`, `RootCAs`, a custom `KeyStore`, `CustomTrustStore`, `CURLOPT_CAINFO`). Verification stays on and only certificates your CA issued are accepted.
- Keep hostname checking on. A valid certificate for *some other* site is still an attacker's certificate. Watch for `HostnameVerifier`s that return `true` and `CURLOPT_SSL_VERIFYHOST` set to `0`.
- If you write a custom validation callback, start from the platform's result and only add rules (pinning, extra checks). A callback that ignores the errors it is handed replaces the whole check.
- Treat "dev only" switches as production bugs waiting to happen: gate them behind something that cannot be set in production, or better, give dev environments a real local CA (for example `mkcert`).
- Use mutual TLS or message signing for high-value service-to-service calls, so a stolen bearer token alone isn't enough.
- Test it: point the client at a server with a self-signed certificate and one with the wrong hostname (badssl.com hosts both), and assert that both connections fail.

## Quiz
Q: The connection uses TLS 1.3 with strong ciphers, but the client has `verify=False`. What does an attacker on the network gain?
- [ ] Nothing, because the traffic is still encrypted
- [x] Everything: they present their own certificate, the client accepts it, and they decrypt, read and modify the traffic before relaying it
- [ ] Only the hostname the client connects to
> Encryption only protects you if the key belongs to the real server. Without certificate validation the client happily negotiates keys with the attacker, who opens a second TLS connection to the real server and sits in the middle.

Q: An internal service's certificate is signed by the company's private CA, and requests fail with "unable to get local issuer certificate". What is the right fix?
- [ ] Set `verify=False` only for that one host
- [ ] Catch the SSL error and retry over plain HTTP
- [x] Configure the client to trust the company CA (for example `verify="/etc/ssl/certs/internal-ca.pem"`) so verification stays on
> The error means the client doesn't know your CA, not that verification is broken. Adding the CA keeps every check (chain, expiry, hostname) and still rejects certificates an attacker made.

Q: A Java client uses the default trust store but installs a `HostnameVerifier` that always returns `true`. Is that safe?
- [ ] Yes, the chain is still verified against trusted CAs
- [x] No: anyone with a valid certificate for *any* domain, such as their own `attacker.example`, can impersonate the server
- [ ] Yes, as long as the certificate is not expired
> Getting a publicly trusted certificate for a domain you own is free and takes minutes. The hostname check is what ties the certificate to the server you meant to reach.

Q: Which custom .NET validation callback is correct for adding certificate pinning?
- [ ] `(msg, cert, chain, errors) => true`
- [ ] `(msg, cert, chain, errors) => cert.GetCertHashString() == pinnedHash`
- [x] `(msg, cert, chain, errors) => errors == SslPolicyErrors.None && cert.GetCertHashString() == pinnedHash`
> The callback replaces the platform's decision. The pin-only version ignores `errors`, so the pinned certificate keeps being accepted after it expires or when it is presented for a host name it wasn't issued for. A pin narrows trust; it doesn't replace the chain, expiry and name checks. Start from the platform's verdict and only add checks.

Q: Why did Apple's 2014 "goto fail" bug matter even though iOS had certificate validation turned on?
- [ ] It disabled HTTPS entirely
- [x] A duplicated `goto fail;` line skipped the signature check on the server's key exchange, so a man-in-the-middle could impersonate servers using the real site's certificate without its private key
- [ ] It only affected self-signed certificates
> Validation means *all* of the checks run. One unconditional jump skipped proof that the server held the certificate's private key. A test with a forged handshake or a code-coverage check would have caught it. An unreachable-code warning could also have flagged it, but Clang's `-Wunreachable-code` is not part of `-Wall`, and with `-Wall` neither GCC nor Clang warned.
