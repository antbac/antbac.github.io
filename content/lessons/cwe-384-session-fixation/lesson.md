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
  Sources for the incident in Impact (OAuth 1.0, April 2009; confirmed through search results, the pages themselves could not be opened from the build environment):
  https://oauth.net/advisories/2009-1/ (the advisory; quoted by the next two)
  https://www.cgisecurity.com/2009/04/oauth-session-fixation-security-flaw-discovered.html (the attacker saves the authorization URI with the request token, the victim clicks it and lands on the provider's genuine approval page)
  https://isc.sans.edu/diary/6244 (the attacker completes the flow with the approved token; access may be persistent)
  https://techcrunch.com/2009/04/22/twitter-oauth-temporarily-disabled-leaves-developers-hanging/ and https://blog.twitter.com/2009/whats-deal-oauth (Twitter switched OAuth off; Yahoo and others made similar decisions)
  https://cwiki.apache.org/confluence/spaces/SHINDIG/pages/115928/OAuthSessionFixationAttack (1.0 obsoleted by 1.0 Revision A on 24 June 2009)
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
You arrive at a hotel, and a friendly stranger in the lobby hands you a key card: "Here, take this one." At the desk, the receptionist checks your passport with great care. Then, instead of cutting a new card, they activate the one already in your hand. You go up to your room, pleased with the security. The stranger, who kept a copy of the card, follows a few minutes later.

On a website, the key card is the **session ID**: a long random value in a cookie that the browser sends with every request. Whoever presents that ID *is* you, as far as the server is concerned. Many sites hand one out before you log in, for example to remember your basket. *Session fixation* is when the ID from before login is still your ID after login. The attacker doesn't need to steal your cookie, because they are the one who gave it to you.

Walk-through: Mallory opens a shop's website and, like every visitor, gets an anonymous session, `a1b2c3`. Next, she gets Ann's browser to use that same ID. If the shop accepts IDs in the URL, a link will do: `https://shop.example/;jsessionid=a1b2c3`. Otherwise she might set the cookie from a sibling subdomain she controls, or spend ten seconds at a shared computer before Ann sits down.

Ann now logs in on the real site, with her real password and even a code from her phone. The server looks up session `a1b2c3` and writes `user_id = 42` into it. Mallory reloads the page she opened earlier, still sending `a1b2c3`, and the shop greets her: "Welcome back, Ann!"

The bug is easy to miss because it is a line that *isn't there*. Code that checks the password and then does `session["user_id"] = user.id` looks finished and passes every test. What's missing is the new key card: a fresh ID, with the old one cancelled.

Login helpers built into frameworks usually take care of this. Django's `login()` and Spring Security change the session ID, and ASP.NET Core's cookie sign-in issues a new authentication cookie. The bug creeps in when someone writes the login by hand or turns that protection off. And login isn't the only such moment: a session that becomes an admin session, or passes a second factor, needs a fresh ID too.

## Impact
Full account takeover, without a stolen password, a fake login page or malware. The victim logs in on the real site, and the attacker rides along for as long as the session lasts. Strong passwords and multi-factor authentication don't help, because the victim does all of that *for* the attacker. If the victim is an administrator, so is the attacker.

A real incident shows that even experts miss it, because this time the bug was in a standard. OAuth 1.0 lets you give an app access to your account on another site without handing over your password. In **April 2009** it turned out that an attacker could start that process in an app, stop halfway, and send the half-finished approval link to a victim. The link led to the provider's genuine approval page, so there was nothing suspicious to spot. When the victim clicked "Allow", the approval was attached to the process the *attacker* had started. The attacker finished it, and their account in the app was now connected to the victim's data.

Twitter switched its OAuth support off while the problem was being sorted out, and Yahoo and others made similar decisions. The fix was a revised protocol, OAuth 1.0a, published that June. It adds a secret code that is issued at the moment of approval and is needed to finish. In other words: a new key card, cut *after* the passport check.

The ordinary version is still around as well. In 2026, advisories for not renewing the session at login were published for the help-desk system osTicket (CVE-2026-9507) and the Elixir login library ash_authentication (CVE-2026-86688).

## Prevention
- Issue a **new session ID at login**, and keep the old one from working: Django `login()` (or `request.session.cycle_key()`), Express `req.session.regenerate()`, Servlet `request.changeSessionId()`, scs `RenewToken()`, Drogon `changeSessionIdToClient()`. Do it before you store the user in the session.
- Do the same on every other privilege change (role elevation, completing a second factor, re-authentication for a sensitive action, a password change) and invalidate the session entirely on logout.
- Prefer the framework's own login function over writing the user ID into the session yourself, and don't switch off built-in protection (for example Spring Security's `sessionFixation().none()`).
- Accept only IDs the server itself created ("strict" session management): reject unknown IDs from the client instead of adopting them (PHP `session.use_strict_mode=1`), and never accept session IDs from the URL (Servlet `tracking-mode` `COOKIE`, PHP `session.use_only_cookies`).
- Make the cookie hard to plant: the `__Host-` prefix (which forces `Secure`, `Path=/` and no `Domain`, so a sibling subdomain can't set it), plus `Secure`, `HttpOnly` and `SameSite`, and HTTPS everywhere with HSTS.
- Test it: log in and check that the session cookie's value changed and that the pre-login value no longer works.

## Quiz
Q: What makes session fixation different from stealing a session cookie?
- [ ] The attacker guesses the session ID by trying millions of them
- [x] The attacker knows the session ID before the victim logs in, and the server keeps using it afterwards
- [ ] The attacker reads the cookie with JavaScript through an XSS bug
- [ ] The attacker intercepts the cookie on an open Wi-Fi network
> The other three all try to get hold of an ID that belongs to the victim. In fixation it goes the other way: the attacker supplies the ID, then waits for the victim to log in with it. The server's mistake is letting an ID from before login become a logged-in one.

Q: A login handler checks the password and then runs `session["user_id"] = user.id`. What is missing?
- [ ] Hashing the user ID before storing it
- [ ] Making the session expire after 30 minutes
- [ ] Encrypting the session cookie
- [x] Replacing the session ID with a new one, and cancelling the old, before storing the user
> Without a new ID, whoever knew the old one now holds a logged-in session. The user ID is stored on the server, so hashing it protects nothing. An expiry time only limits how long the attacker can stay. An encrypted cookie still works when it's copied: the attacker sends back the same encrypted value.

Q: "Our session IDs are 256 bits of pure randomness, so nobody can guess one. We're safe from fixation." What's wrong with that?
- [x] The attacker doesn't guess an ID: the site gives them one when they visit
- [ ] 256 bits is too short, and it should be at least 512
- [ ] Nothing, as long as the IDs come from a cryptographically secure generator
- [ ] Random IDs are only safe if they are also hashed in the database
> Secure random IDs are necessary, but they stop *guessing*. Here the attacker simply asks for an ID, as any visitor can, and plants it in the victim's browser. Longer IDs don't change that. Hashing them in the database helps if the database leaks, which isn't this attack.

Q: The victim logs in with a password and a one-time code from an authenticator app. Does that stop a session fixation attack?
- [ ] Yes, the attacker doesn't have the second factor
- [ ] Yes, but only if the code is different every time
- [x] No, the attacker never logs in: they use the session that the victim logged in with
- [ ] No, because the attacker can read the code from the session
> A second factor protects the login step, and the attacker skips that step. The victim enters every code correctly, and the server then marks the session as logged in, for everyone who knows its ID. Whether the codes change, or can be read, makes no difference.

Q: Which cookie setting stops a page on `blog.example.com` from planting a session cookie for `shop.example.com`?
- [ ] `HttpOnly`
- [x] A cookie name that starts with `__Host-`
- [ ] `SameSite=Strict`
- [ ] `Secure`
> Browsers only accept a `__Host-` cookie if it is `Secure`, has `Path=/` and has no `Domain`, so only the host itself can set it. `HttpOnly` hides a cookie from JavaScript, and `SameSite` controls when it is *sent*, not who may set it. `Secure` alone doesn't help, because the blog can use HTTPS too.

Q: Besides login, when should an application issue a new session ID?
- [ ] Never: once at login is enough
- [ ] On every single request
- [ ] Only when the user changes their password
- [x] Whenever the session gains power, such as entering admin mode or passing a second factor
> Each time a session becomes more powerful, an ID that someone already knew becomes more valuable. A password change is a good moment too, but not the only one. Changing the ID on every request isn't required, and it can break parallel requests that still carry the previous one. On logout, destroy the session entirely.
