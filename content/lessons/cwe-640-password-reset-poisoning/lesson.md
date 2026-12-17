<!--
  Sources:
  https://cwe.mitre.org/data/definitions/640.html (Weak Password Recovery Mechanism for Forgotten Password)
  https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning (the attack: forged Host / X-Forwarded-Host, token delivered to the attacker's server)
  https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html (tokens: random, single-use, short-lived, stored securely; build the URL from a trusted value, not the Host header; same response whether or not the account exists; don't log the user in automatically)
  https://docs.djangoproject.com/en/stable/topics/security/#host-header-validation (get_host() validates against ALLOWED_HOSTS; reading request.META directly bypasses it; X-Forwarded-Host only with USE_X_FORWARDED_HOST)
  https://bugzilla.mozilla.org/show_bug.cgi?id=741740 (X-Forwarded-Host overriding the domain in a password reset link)
  https://nvd.nist.gov/vuln/detail/CVE-2026-42606 (AzuraCast before 0.23.6 trusted X-Forwarded-Host in the forgot-password flow; fixed in 0.23.6)
  https://advisories.gitlab.com/pypi/irrd/CVE-2026-28681/ (IRRd 4.4.0 to before 4.4.5 and 4.5.0 to before 4.5.1: Host header in password reset; accounts with 2FA could not be logged into)
  https://nvd.nist.gov/vuln/detail/cve-2025-61132 (braindump v0.4.14: reset link built with Flask url_for(_external=True) without a fixed SERVER_NAME)
  https://nvd.nist.gov/vuln/detail/CVE-2023-7028 (GitLab 16.1.0 onward: reset emails could be delivered to an unverified address; CVSS 10; patched 11 Jan 2024)
  https://www.securityweek.com/1400-gitlab-servers-impacted-by-exploited-vulnerability/amp/ and https://thehackernews.com/2024/05/cisa-warns-of-active-exploitation-of.html (CISA added CVE-2023-7028 to KEV on 1 May 2024; 2FA blocked takeover)
  https://github.com/AzuraCast/AzuraCast/security/advisories/GHSA-gv7r-3mr9-h5x8 (AzuraCast: the reset flow also cleared the 2FA secret)
  https://github.com/irrdnet/irrd/security/advisories/GHSA-22m3-c7vp-49fj (IRRd: 2FA accounts could not be logged into after a poisoned reset)
  https://www.djangoproject.com/weblog/2011/sep/09/security-releases-issued/ (Django 1.3.1: X-Forwarded-Host no longer trusted by default, USE_X_FORWARDED_HOST)
  https://www.djangoproject.com/weblog/2012/oct/17/security/ (get_host() let password-reset code build arbitrary URLs)
  https://docs.djangoproject.com/en/stable/releases/1.4.4/ (ALLOWED_HOSTS added, February 2013)
  https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/proxy-load-balancer and https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.builder.forwardedheadersoptions.knownnetworks (since 8.0.17/9.0.6 X-Forwarded-* headers from proxies not in KnownProxies/KnownNetworks are ignored; KnownNetworks obsolete in .NET 10, use KnownIPNetworks); https://learn.microsoft.com/aspnet/core/breaking-changes/8/forwarded-headers-unknown-proxies
  https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy (what Referer carries under each policy)
  https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/kestrel/host-filtering (AllowedHosts / host filtering middleware)
  https://expressjs.com/en/api.html#req.hostname (req.hostname reads X-Forwarded-Host when "trust proxy" is enabled)
-->
# CWE-640
order: 41
name: Weak Password Recovery Mechanism for Forgotten Password
short: Password Reset Poisoning
category: Web & Requests

## Summary
"Forgot your password?" is a second login form: whoever holds the reset link can set a new password, no old one needed. That makes the link as valuable as the password itself, and the code that builds it deserves the same care as the login check. The most common mistake is where the link's **host name** comes from. Many apps build it from the incoming request (`request.host`, `req.get("host")`, `Url.Action(..., Request.Scheme)`, `url_for(..., _external=True)`) so the same code works on localhost, staging and production. But the `Host` header, and `X-Forwarded-Host` when a proxy setting trusts it, is just text the client chose.

A walk-through, called **password reset poisoning**: Mallory sends `POST /forgot-password` with `email=alice@example.com`, but sets the header `Host: evil.example` (or adds `X-Forwarded-Host: evil.example`). The server finds Alice's account, creates a perfectly good random token and emails Alice a link to `https://evil.example/reset?token=9f2c…`. The email really comes from the shop, passes every SPF and DKIM check, and looks exactly like the one Alice would get had she asked herself. If she clicks it (or a link-scanning mail filter fetches it for her), the token arrives in Mallory's server log. Mallory opens `https://shop.example/reset?token=9f2c…` on the real site and picks Alice's new password. The token was unguessable; Mallory never had to guess it, because the server posted it to her.

The forged request has to reach the app, which is common: the app is the default virtual host, a load balancer forwards every `Host` as-is, or a framework setting such as Express `trust proxy`, Spring's `ForwardedHeaderFilter`, or ASP.NET Core's forwarded-headers middleware with its known-proxy lists cleared, believes `X-Forwarded-Host` from anyone. The fix is to stop asking the request where the site lives: put the public base URL in configuration.

The same CWE covers the rest of the recovery flow: a token that is guessable, never expires or can be reused; a reset sent to an address the user never verified; security questions whose answers are on social media; and a "no account with that email" message that lets attackers list your users.

## Impact
Account takeover of any user whose email address the attacker knows, starting from a message the victim's own mail system trusts. Admin accounts are the usual target. Advisories for this exact pattern keep coming: AzuraCast before 0.23.6 trusted `X-Forwarded-Host` when it built reset links (CVE-2026-42606), IRRd let the `Host` header choose the reset link's domain (CVE-2026-28681, fixed in 4.4.5 and 4.5.1), and braindump built its link with Flask's `url_for(_external=True)` without a fixed server name (CVE-2025-61132). Django has hardened `get_host()` in steps: since 2011 it ignores `X-Forwarded-Host` unless `USE_X_FORWARDED_HOST` is set, and after 2012 reports that a crafted `Host` header could make its password-reset code build arbitrary URLs, Django 1.4.4 and 1.5 (2013) added the `ALLOWED_HOSTS` check.

A different recovery bug shows how much is at stake: from GitLab 16.1.0, a crafted request could have reset emails delivered to an address the attacker controlled and had never verified (CVE-2023-7028, CVSS 10.0). It was patched in January 2024, and CISA added it to its catalog of actively exploited vulnerabilities on 1 May 2024. In both the GitLab and IRRd cases, accounts with two-factor authentication had their password reset but could not be logged into. AzuraCast's reset, by contrast, also removed the account's two-factor secret, so there a captured token meant full takeover.

## Prevention
- Build reset links (and every other absolute URL in emails) from a configured public base URL such as `PUBLIC_BASE_URL=https://shop.example`, never from `Host`, `X-Forwarded-Host` or `Forwarded`.
- Validate the `Host` header against an allowlist anyway: `ALLOWED_HOSTS` in Django, `AllowedHosts` (host filtering) in ASP.NET Core, an explicit `server_name` and a default server that rejects unknown hosts in nginx. Use `request.get_host()` in Django, not `request.META["HTTP_HOST"]`, which skips the check.
- Trust forwarded headers only from your own proxy: in Express, `trust proxy` set to the proxy's address rather than `true`; in ASP.NET Core, `KnownProxies`/`KnownIPNetworks` (`KnownNetworks` before .NET 10); in Spring, enable `ForwardedHeaderFilter` only behind a proxy that overwrites the headers. In every case the proxy itself must set or strip `X-Forwarded-Host` rather than pass on the client's copy, or trusting only the proxy changes nothing.
- Make tokens random (at least 128 bits from a CSPRNG), single-use, short-lived (minutes to an hour), tied to one account, and stored hashed. Invalidate them when the password changes, and sign out other sessions.
- Send resets only to addresses the user has verified, and only to the address on the account. Never to an address taken from the request.
- Give the same response whether or not the account exists, rate-limit the endpoint, and notify the user after the password is changed. Ask for the second factor after the reset, and never let the reset remove it, so a stolen link alone isn't enough.
- Add `Referrer-Policy: no-referrer` to the reset page so the token in its URL isn't sent to other sites in the `Referer` header when the page loads their resources or the user follows a link. It does not stop scripts running on the page from reading the URL, so keep third-party scripts off the reset page.

## Quiz
Q: The reset token is 32 random bytes from a CSPRNG, single-use and valid for 15 minutes. The link is built as `"https://" + request.headers["Host"] + "/reset?token=" + token`. How does an attacker take over Alice's account?
- [ ] By brute-forcing the token within the 15 minutes
- [x] By requesting a reset for Alice with `Host: evil.example`, so the genuine email links to the attacker's server and delivers the token there when Alice (or a link scanner) opens it
- [ ] By replaying Alice's old, already-used token
- [ ] They can't: a strong token makes the flow safe
> Token strength doesn't help if the server sends the token to the attacker. The `Host` header is chosen by the client, so it decides where the link points. Build the URL from configuration.

Q: An Express app sits behind a load balancer, sets `app.set("trust proxy", true)` and builds links with `req.protocol + "://" + req.hostname`. Why is this still exploitable?
- [ ] `req.hostname` always returns `localhost` behind a proxy
- [ ] `trust proxy` disables HTTPS
- [x] With `trust proxy` set to `true`, `req.hostname` reads `X-Forwarded-Host`, which the attacker can send themselves if the proxy passes it through
- [ ] It isn't; `req.hostname` is validated by Express
> `true` trusts the forwarded headers from every client, not just your proxy. Either restrict `trust proxy` to the proxy's address and make the proxy overwrite the header, or, simpler, don't derive link hosts from the request at all.

Q: Which change fixes password reset poisoning most reliably?
- [ ] Adding a CAPTCHA to the forgot-password form
- [ ] Making the token 64 bytes instead of 32
- [ ] Rejecting requests whose `Host` contains the word "evil"
- [x] Building the link from a configured public base URL, and also rejecting requests with an unexpected `Host`
> A fixed base URL removes the attacker's control over where the link points; a host allowlist is defence in depth that also protects other code that reads the host. A CAPTCHA only slows the attacker down (they solve it once per victim), a longer token changes nothing, and a deny-list of names can't list every attacker domain.

Q: The forgot-password page says "No account is registered with that address" for unknown emails. What is the problem?
- [x] It lets attackers find out which email addresses have accounts, for phishing, credential stuffing or targeted resets
- [ ] It makes the token predictable
- [ ] It sends the reset email to the attacker
- [ ] Nothing; telling users their typo helps them
> Account enumeration is part of CWE-640. Show the same message ("If an account exists, we've sent an email") either way, and keep the response time similar too.

Q: In January 2024 GitLab patched CVE-2023-7028 (CVSS 10.0). What was the flaw?
- [ ] Reset tokens were generated with `Math.random()`
- [ ] The reset link was built from the `Host` header
- [x] A crafted request could make GitLab send the reset email to an additional, unverified address controlled by the attacker
- [ ] Reset tokens never expired
> The recovery flow trusted an address the attacker supplied. Send resets only to the verified address on the account. Users with two-factor authentication were protected from takeover, which is why asking for the second factor after a reset matters.
