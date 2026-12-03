# CWE-352
order: 3
name: Cross-Site Request Forgery (CSRF)
short: Cross-Site Request Forgery (CSRF)
category: Web & Requests

## Summary
The server trusts a state-changing request just because it arrived with the user's session cookie. The trouble is that browsers attach cookies to *every* request to your site, including requests started by someone else's page. So the attacker never needs your password: they only need you to visit their page while you're logged in. Example: `cat-pictures.example` contains a hidden `<form action="https://bank.example/transfer" method="post">` with `to=attacker&amount=5000`, plus one line of JavaScript that submits it on page load. Your browser dutifully sends the POST with your bank cookie, and the bank sees a perfectly normal transfer from you. Think of it as someone forging your signature by holding your hand while you sign.

## Impact
Anything the victim can do with one request, the attacker can make them do: change the account email (then use "forgot password" to take over the account), transfer money, add an admin, or change settings. The attacker can't read the response, but they rarely need to. In 2008, Princeton researchers Bill Zeller and Edward Felten found CSRF bugs on four major sites, including ING Direct, where a forged request could open a new account in the victim's name and move the victim's money into it. ING fixed it after the private report.

## Prevention
- Require an unpredictable anti-CSRF token (synchronizer or double-submit) on every state-changing request: another site can make the browser *send* a request but can't *read* your page to learn the token.
- Set session cookies with `SameSite=Lax` or `Strict` so browsers leave them off cross-site POSTs — a strong second layer, not a replacement for tokens.
- Never change state with `GET` requests: an `<img src>` or a link can trigger them, and `SameSite=Lax` still sends cookies on top-level GET navigations.
- Use your framework's built-in CSRF protection rather than rolling your own, and don't disable it to silence a 403.

## Quiz
Q: Why doesn't "the request carries a valid session cookie" prove the user meant to send it?
- [ ] Session cookies can expire in the middle of the request
- [ ] HTTPS can be intercepted, so the cookie may be stolen
- [x] Browsers attach cookies automatically, even when another site triggers the request
- [ ] The cookie might belong to a different browser tab
> Cookies are "ambient" credentials: the browser adds them to any request to your domain, whoever started it. Expiry and tabs are irrelevant, since the cookie is valid and shared across tabs. CSRF also doesn't need to steal the cookie; it borrows it. A CSRF token proves the request came from your own page.

Q: A developer adds a CSRF check to every POST handler but leaves `GET /account/delete?confirm=yes` as it is. What's the problem?
- [x] Any page can trigger it with `<img src="https://app.example/account/delete?confirm=yes">`
- [ ] Nothing: GET requests can't carry cookies
- [ ] Nothing: `SameSite=Lax` blocks all cross-site requests
> GET requests carry cookies, and an image tag fires one with no clicks needed. `SameSite=Lax` still sends cookies on top-level GET navigations, so a plain link works too. Rule: GET reads, other methods write, and the writes need a CSRF token.

Q: Forms start failing with 403 "invalid CSRF token" after a redesign. What's the right fix?
- [ ] Disable CSRF protection for those routes
- [ ] Accept the request if the token is missing but the cookie is valid
- [x] Make the new forms (or JavaScript calls) include the token the framework provides
> The 403 is the protection working: the new forms just aren't sending the token. Disabling it, or accepting requests without a token, reopens exactly the hole the check exists for. Only APIs that don't use cookies for auth (for example, a bearer token in a header) can safely skip CSRF tokens.
