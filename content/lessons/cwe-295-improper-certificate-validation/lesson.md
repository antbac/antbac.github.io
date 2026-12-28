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
  https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509certificate2.createfrompemfile (also needs a private key, so it can't load a CA certificate; X509Certificate2Collection.ImportFromPemFile can)
  https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509chainpolicy.revocationmode (default Online; SslClientAuthenticationOptions.CertificateRevocationCheckMode defaults to NoCheck and is ignored once CertificateChainPolicy is set)
  Checked by running (Dec 2026): the C# example on .NET 10 and the Java trust-all manager, against local servers with a private-CA, a self-signed and a wrong-name certificate. The parameterless GetCertHashString() returns a SHA-1 hash.
  https://nodejs.org/api/tls.html (ca option replaces the default roots)
  https://www.imperialviolet.org/2014/02/22/applebug.html (goto fail: the duplicated line and why the signature check was skipped)
  https://mail.openjdk.org/pipermail/net-dev/2025-March/025984.html (java.net.http.HttpClient: no HostnameVerifier; disableHostnameVerification property is test-only)
  https://www.feedly.com/cve/cwe/295 (stream of 2025-2026 CWE-295 CVEs, e.g. CVE-2025-70043: a Node.js package disabling certificate checks in its TLS socket options)
  https://tidbits.com/2014/02/25/10-9-2-fixes-critical-ssl-security-bug-adds-facetime-audio/ and https://www.macrumors.com/2014/02/25/osx-update-ssl-facetime-audio (goto fail: OS X 10.9.2 fix on 25 Feb 2014)
  https://sektioneins.de/blog/14-02-22-Apple-SSL-BUG.html (goto fail: iOS 7.0.6 and 6.1.6 released on 21 Feb 2014)
-->
# CWE-295
order: 30
name: Improper Certificate Validation
short: Improper Certificate Validation
category: Cryptography

## Summary
HTTPS makes three promises: nobody can read the traffic, nobody can change it, and you're really talking to the server you named. The first two are worthless without the third. Encryption to the wrong party is an armoured van that drives your money, very safely, straight to the robber's house.

The *certificate check* is what keeps the third promise. A certificate is the server's ID card, and the client should ask three things about it. Was it issued by an authority (a **CA**) I trust? Is it in date? Does it carry the **hostname I dialled**? Mainstream HTTP clients (`requests`, Node's `https`, Java's `HttpClient`, .NET's `HttpClient`, Go's `net/http`, libcurl) ask all three by default. Lower-level APIs may not: raw OpenSSL and Java's `SSLSocket` skip the hostname question unless you turn it on.

So the bug is almost always a developer switching the check off: `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, a Java `TrustManager` with an empty `checkServerTrusted`, or a .NET callback that returns `true`. The motive is innocent. An internal service has a certificate from the company's own CA, the call fails with "unable to get local issuer certificate", and the first answer on the internet makes the error go away. It does, in the way that taking the battery out makes a smoke alarm stop beeping. Then the line marked `# TODO: remove before prod` ships to prod.

Walk-through: a checkout service calls `https://billing.internal.example` with `verify=False` and an API key in the `Authorization` header. An attacker has a foothold on the same network (a hacked printer will do) and uses ARP or DNS spoofing so that connections meant for the billing server reach them instead. They need a certificate, so they make one: `openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=billing.internal.example"`. It takes seconds, and no CA has vouched for it. A client that checks would hang up here. This one says "looks great" and sends the API key over a perfectly encrypted connection to the attacker. The attacker notes it down, forwards the request to the real server and passes the answer back, editing whatever they like on the way. Checkout works, the logs look normal, and nobody notices.

## Impact
A full **man-in-the-middle** position. The attacker can read credentials, API keys and session tokens, and change what comes back: prices, scripts, software updates, or data that other systems believe because "it came over TLS". It doesn't take a nation-state. Public Wi-Fi, a malicious proxy or one compromised machine on a flat network is enough.

A real incident: Apple's **"goto fail"** bug (CVE-2014-1266). The code that checks the server's signature during the TLS handshake was a series of tests, each followed by `goto fail;` to bail out if the test failed. One of those lines appeared twice in a row. The first belonged to its `if`. The second, despite its neat indentation, belonged to nothing, so it *always* ran and jumped past the signature check while the error code still said "no error". An attacker on the network could show a real site's public certificate without having the private key behind it, and iPhones, iPads and Macs running OS X 10.9 believed them. Apple fixed iOS on 21 February 2014, which told the whole world where to look, and OS X four days later. One spare line of code, and the ID check became a formality.

Apple's was a slip. Many others did it on purpose. In 2012 the study *The Most Dangerous Code in the World* found broken validation in Amazon's EC2 Java library, in Amazon's and PayPal's merchant SDKs, and in several e-commerce platforms: code whose whole job was handling payments. The same year, Fahl et al. found potentially interceptable TLS code in 1,074 of 13,500 Android apps. New CVEs of this type are still published regularly, many for SDKs, agents and installers that ship with verification switched off.

## Prevention
- Never disable verification in shipped code. If a server's certificate fails, fix the trust, not the check. Grep for `verify=False`, `rejectUnauthorized`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `InsecureSkipVerify`, `CURLOPT_SSL_VERIFYPEER, 0`, trust-all `TrustManager`s and callbacks that return `true`, and fail CI on them (CodeQL, Semgrep and Bandit all have rules).
- For an internal or private CA, pass that CA to the client (`verify="ca.pem"`, `ca:`, `RootCAs`, a custom `KeyStore`, `CustomTrustStore`, `CURLOPT_CAINFO`). Verification stays on and only certificates your CA issued are accepted.
- Keep hostname checking on. A valid certificate for *some other* site is still an attacker's certificate. Watch for `HostnameVerifier`s that return `true` and `CURLOPT_SSL_VERIFYHOST` set to `0`.
- If you write a custom validation callback, start from the platform's result and only add rules (pinning, extra checks). A callback that ignores the errors it is handed replaces the whole check.
- Treat "dev only" switches as production bugs waiting to happen: gate them behind something that cannot be set in production, or better, give dev environments a real local CA (for example `mkcert`).
- Use mutual TLS or message signing for high-value service-to-service calls, so a stolen bearer token alone isn't enough.
- Test it: point the client at a server with a self-signed certificate and one with the wrong hostname (badssl.com hosts both), and assert that both connections fail.

## Quiz
Q: The connection uses TLS 1.3 with strong ciphers, but the client has `verify=False`. What does an attacker who can intercept the connection gain?
- [ ] Nothing, because the traffic is still encrypted
- [ ] Only the name of the host the client connects to
- [x] Everything: they present their own certificate, the client accepts it, and they read and change the traffic before passing it on
- [ ] Nothing, unless they also steal the real server's private key
> The traffic is encrypted, but with keys agreed with the attacker, who opens a second TLS connection to the real server and sits in the middle. Seeing only the hostname is what an eavesdropper gets when verification is *on*. The real private key would matter if the client checked who it was talking to; with `verify=False`, any homemade certificate does the job.

Q: An internal service's certificate is signed by the company's private CA, and requests fail with "unable to get local issuer certificate". What is the right fix?
- [x] Tell the client to trust the company CA, for example `verify="/etc/ssl/certs/internal-ca.pem"`
- [ ] Set `verify=False`, but only for that one host
- [ ] Catch the SSL error and retry over plain HTTP
- [ ] Set `verify=False`, since the service is only reachable from the internal network
> The error means "I don't know this CA", so introduce them. Every check stays on, and an attacker's homemade certificate is still rejected. Switching verification off for one host exposes exactly the host your API key goes to. Falling back to HTTP lets an attacker trigger the downgrade just by causing an SSL error. And "internal only" holds until the first compromised laptop, or printer, joins the network.

Q: A Java client uses the default trust store but installs a `HostnameVerifier` that always returns `true`. Is that safe?
- [ ] Yes, the certificate must still come from a trusted CA
- [ ] Yes, as long as the certificate hasn't expired
- [ ] No, because without the hostname check the traffic is no longer encrypted
- [x] No, anyone with a valid certificate for *any* domain, such as their own `attacker.example`, can impersonate the server
> This is checking that a passport is genuine without looking at the name in it. A trusted certificate for a domain you own is free and takes minutes to get, so "trusted CA" and "in date" are easy for an attacker to satisfy. The traffic is still encrypted; it's just encrypted to the wrong party. The hostname check ties the certificate to the server you meant to reach.

Q: Which custom .NET validation callback is correct for adding certificate pinning?
- [ ] `(msg, cert, chain, errors) => true`
- [x] `(msg, cert, chain, errors) => errors == SslPolicyErrors.None && cert.GetCertHashString(HashAlgorithmName.SHA256) == pinnedHash`
- [ ] `(msg, cert, chain, errors) => cert.GetCertHashString(HashAlgorithmName.SHA256) == pinnedHash`
- [ ] `(msg, cert, chain, errors) => errors == SslPolicyErrors.None || cert.GetCertHashString(HashAlgorithmName.SHA256) == pinnedHash`
> Your callback *replaces* the platform's decision, so start from its verdict in `errors` and only make it stricter. Returning `true` accepts everyone. The pin-only version ignores `errors`, so the pinned certificate is still accepted after it expires or for a hostname it wasn't issued for. The version with `||` looks almost right, but any certificate that passes the normal checks gets in without matching the pin, so the pin adds nothing.

Q: In Apple's "goto fail" bug, one check was skipped: the signature proving the server holds its certificate's private key. The certificate itself was still checked. Why was that so bad?
- [ ] It wasn't: a valid certificate is proof enough of who the server is
- [ ] It meant that connections silently fell back to plain HTTP
- [x] Certificates are public, so an attacker could show the real site's certificate without owning its private key
- [ ] It only mattered for servers with self-signed certificates
> A server hands its certificate to everyone who connects, so having a copy proves nothing. The signature is what shows that the sender owns the matching private key. The connection stayed on HTTPS, which is why nothing looked wrong, and ordinary sites with proper certificates were the ones being impersonated. The lesson for your own code: test that bad connections *fail*. A test suite that only makes successful connections passes happily with verification switched off.
