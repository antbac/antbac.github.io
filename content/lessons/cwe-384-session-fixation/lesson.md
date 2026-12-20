<!--
  Sources:
  https://cwe.mitre.org/data/definitions/384.html (Session Fixation)
  https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/Session_Management_Cheat_Sheet.md ("Renew the Session ID After Any Privilege Level Change", strict vs permissive session management)
  https://owasp.org/www-community/attacks/Session_fixation
  https://www.acrossecurity.com/papers/session_fixation.pdf (Mitja Kolšek, "Session Fixation Vulnerability in Web-based Applications", ACROS Security, 2002: the paper that named the attack)
  https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#cookie_prefixes (__Host- prefix: Secure, no Domain, Path=/)
  https://www.php.net/manual/en/session.configuration.php#ini.session.use-strict-mode
  https://github.com/django/django/blob/main/django/contrib/auth/__init__.py (login() calls session.cycle_key(), or flush() when a different user was logged in)
  https://github.com/expressjs/session#sessionregeneratecallback
  https://github.com/jakartaee/servlet/blob/master/api/src/main/java/jakarta/servlet/http/HttpServletRequest.java (changeSessionId, since Servlet 3.1)
  https://docs.spring.io/spring-security/reference/servlet/authentication/session-management.html (session fixation protection, changeSessionId by default)
  https://github.com/alexedwards/scs#preventing-session-fixation (RenewToken)
  https://github.com/drogonframework/drogon/blob/master/lib/inc/drogon/Session.h (Session::changeSessionIdToClient)
  https://learn.microsoft.com/en-us/aspnet/core/fundamentals/app-state (ASP.NET Core session is not for authentication; its cookie is separate)
  Recent CVEs found while searching (Dec 2026, read from CVE aggregator summaries): CVE-2026-9507 (osTicket: OSTSESSID stays active after login),
  CVE-2026-86688 (ash_authentication: session ID not renewed on sign-in), CVE-2026-48545 (Gradio: cookie injection enabling cross-Space session fixation),
  CVE-2026-141330 (oPodSync <= 0.6.0: login.php accepts an attacker-supplied session token).
  Audit sources (Dec 2026): NVD/INCIBE CVE-2026-9507; osv.dev and GHSA-v577-944g-7h3x for CVE-2026-86688; NVD/SentinelOne/Rapid7 for CVE-2026-48545
  (shared httpx client in the reverse proxy replayed a parent-domain cookie: not a missing renewal at login); VulnCheck for CVE-2026-141330;
  dotnet/AspNetCore.Docs app-state.md and dotnet/aspnetcore ISession.cs (no API to issue a new session ID; expired-session cookies are reused).
-->
# CWE-384
order: 44
name: Session Fixation
short: Session Fixation
category: Access Control

## Summary
After you log in, a website remembers you with a **session ID**: a long random value in a cookie that the browser sends with every request. Whoever presents that ID *is* you, as far as the server is concerned. Session fixation is when the server lets the session ID that existed *before* login carry on being the ID *after* login. If an attacker can choose or learn that pre-login ID, they don't need to steal your cookie later: they already have it, because they gave it to you.

A walk-through: a shop hands every visitor an anonymous session so they can fill a basket. The attacker visits first and gets session ID `a1b2c3`. They then get the victim's browser to use that same ID, for example with a link that carries it in the URL (`https://shop.example/;jsessionid=a1b2c3`), a page on a sibling subdomain that sets a cookie for the parent domain, or a few seconds at a shared or kiosk computer. The victim logs in normally, with their real password and even with a second factor. The login handler writes `user_id = 42` into the *existing* session and keeps the ID. The attacker now sends a request with cookie `a1b2c3` and is logged in as the victim.

The bug is easy to write because it is the absence of one line. Code that does `session["user_id"] = user.id` after checking a password looks complete, works in every test, and stays vulnerable. Frameworks with built-in login helpers give you a fresh identifier at login: Django's `login()` and Spring Security rotate the session ID, and ASP.NET Core's cookie sign-in issues a new authentication cookie; the bug appears when a developer stores the user in the session by hand, writes a custom login endpoint, or turns the protection off. Session fixation also covers any other privilege change: elevating to admin, finishing a second factor, or "sudo mode" before a sensitive action should get a fresh ID too.

## Impact
Full account takeover with no password, no phishing page and no malware: the victim logs in on the real site and the attacker rides along in the same session for as long as it stays valid. Because the attacker never touches the credentials, multi-factor authentication, password managers and breach monitoring don't help. If the victim is an administrator, the attacker gets the admin session.

The attack was named in 2002 (Mitja Kolšek, ACROS Security) and still turns up regularly. In 2026 alone, advisories for missing session-ID renewal on login were published for osTicket (CVE-2026-9507: the `OSTSESSID` cookie stayed valid after login), the Elixir library ash_authentication (CVE-2026-86688: the session was not renewed on sign-in) and a range of smaller web applications. Fixation doesn't only happen at login, either: in Gradio (CVE-2026-48545) a reverse-proxy endpoint shared one HTTP client, and so one cookie jar, between all users, so a cookie set by a malicious Space was replayed in everyone's later requests to other Spaces.

## Prevention
- Issue a **new session ID at login**, and keep the old one from working: Django `login()` (or `request.session.cycle_key()`), Express `req.session.regenerate()`, Servlet `request.changeSessionId()`, scs `RenewToken()`, Drogon `changeSessionIdToClient()`. Do it before you store the user in the session.
- Do the same on every other privilege change (role elevation, completing a second factor, re-authentication for a sensitive action, a password change) and invalidate the session entirely on logout.
- Prefer the framework's own login function over writing the user ID into the session yourself, and don't switch off built-in protection (for example Spring Security's `sessionFixation().none()`).
- Accept only IDs the server itself created ("strict" session management): reject unknown IDs from the client instead of adopting them (PHP `session.use_strict_mode=1`), and never accept session IDs from the URL (Servlet `tracking-mode` `COOKIE`, PHP `session.use_only_cookies`).
- Make the cookie hard to plant: the `__Host-` prefix (which forces `Secure`, `Path=/` and no `Domain`, so a sibling subdomain can't set it), plus `Secure`, `HttpOnly` and `SameSite`, and HTTPS everywhere with HSTS.
- Test it: log in and check that the session cookie's value changed and that the pre-login value no longer works.

## Quiz
Q: What makes session fixation different from stealing a session cookie?
- [ ] The attacker guesses the session ID by brute force
- [x] The attacker gets the victim to use a session ID the attacker already knows, and the server keeps that ID after the victim logs in
- [ ] The attacker reads the cookie with JavaScript through an XSS bug
> In fixation the attacker never needs to read the victim's cookie: they choose or obtain it beforehand. The server's mistake is letting a pre-login ID become an authenticated one.

Q: A login handler checks the password and then runs `session["user_id"] = user.id`. What is missing?
- [ ] Hashing the user ID before storing it
- [ ] Setting the session to expire after 30 minutes
- [x] Rotating the session ID (creating a new one and discarding the old) before storing the user
> Without a new ID, whoever knew the pre-login session ID now holds a logged-in session. Rotate first, then store the user, or use the framework's login helper, which does both.

Q: The victim logs in with a password and a one-time code from an authenticator app. Does that stop a session fixation attack?
- [ ] Yes, the attacker doesn't have the second factor
- [x] No, the attacker never logs in themselves; they reuse the session the victim authenticated
> MFA protects the login step. Fixation skips it: the victim completes every factor, and the server marks the attacker-known session as authenticated.

Q: Which cookie setting stops a page on `blog.example.com` from planting a session cookie for `shop.example.com`?
- [ ] `HttpOnly`
- [ ] `SameSite=Lax`
- [x] Naming the cookie with the `__Host-` prefix
> A `__Host-` cookie must be `Secure`, have `Path=/` and no `Domain` attribute, so only the exact host can set it. `HttpOnly` only hides the cookie from JavaScript, and `SameSite` controls when the cookie is sent, not who can set it.

Q: Besides login, when else should an application issue a new session ID?
- [ ] On every single request
- [x] On any privilege change, such as becoming an admin or completing a second factor, and the session should be destroyed on logout
- [ ] Only when the user changes their password
> Any moment the session gains power is a moment a known pre-change ID becomes valuable. Rotating on every request isn't required, and it can break parallel requests that still carry the previous ID.
