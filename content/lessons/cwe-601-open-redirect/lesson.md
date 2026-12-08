<!--
  Sources:
  https://cwe.mitre.org/data/definitions/601.html (URL Redirection to Untrusted Site ('Open Redirect'))
  https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html (avoid user-chosen destinations, map IDs to URLs, allow-lists)
  https://www.rfc-editor.org/rfc/rfc9700 (OAuth 2.0 Security Best Current Practice, 2025: exact redirect URI matching; clients and authorization servers must not expose open redirectors)
  https://sec.okta.com/articles/2021/02/stealing-oauth-tokens-open-redirects (open redirect on an allow-listed host + fragment carried across the redirect = stolen token)
  https://nvd.nist.gov/vuln/detail/CVE-2026-27191 (Feathers @feathersjs/authentication-oauth, Feb 2026: redirect value appended to the base origin, "@attacker.example" turns the origin into userinfo)
  https://github.com/traccar/traccar/security/advisories/GHSA-ccc7-4r59-4pp7 (Traccar CVE-2026-25649, 2026: its own OIDC provider endpoint sent codes to any redirect_uri, no allow-list; fixed in 6.12.0/6.15.0)
  https://github.com/lin-snow/Ech0/security/advisories/GHSA-p64j-f4x9-wq66 (Ech0, 2026: redirect URI allow-list compared only scheme and host, so any path on an allowed host received the one-time exchange code; leaks via Referer, analytics or an open redirect there; fixed in 4.7.3)
  https://github.com/oauthstuff/draft-ietf-oauth-security-topics (RFC 9700 source, section "Redirect URI Validation Attacks on Implicit Grant": browsers re-attach the fragment when the Location header has none, so an open redirector at the client leaks tokens from the implicit grant or response_mode=fragment; RFC 9110 section 17.11)
  https://learn.microsoft.com/en-us/aspnet/core/security/preventing-open-redirects (Url.IsLocalUrl, LocalRedirect)
  Browser behaviour: "//host" is a protocol-relative URL; WHATWG URL parsing treats "\" like "/" for http(s) and strips tab/CR/LF, so "/\host" and "/\t/host" also leave the site.
-->
# CWE-601
order: 32
name: URL Redirection to Untrusted Site ('Open Redirect')
short: Open Redirect
category: Web & Requests

## Summary
The application sends the browser to a URL taken from the request, usually a `?next=`, `?returnUrl=` or `?redirect_uri=` parameter, without checking where it points. The classic spot is "log in, then go back to where you were": `https://shop.example/login?next=/cart` is handy, but `https://shop.example/login?next=https://shop-example.evil.net/login` works just as well. The victim sees a link to the real site, logs in on the real page, and is then bounced to a pixel-perfect copy that says "wrong password, try again".

Checking the destination is harder than it looks, because browsers are generous about what counts as a URL. `//evil.example` is a protocol-relative link to another host, browsers treat `/\evil.example` the same way and silently drop tabs and newlines, and `https://shop.example@evil.example` is a URL whose *host* is `evil.example`. A check written with `startsWith` or `contains` on the raw string almost always has a bypass.

## Impact
On its own, an open redirect borrows your domain's reputation: phishing links start with a domain users and mail filters trust. Chained, it gets much worse. OAuth and single sign-on send authorization codes and tokens to a `redirect_uri`; if the identity provider only checks that this URI is *somewhere on* your domain, the attacker can point it at an open redirect on that domain. A token or code delivered in the URL fragment (the implicit flow, or `response_mode=fragment`) then reaches the attacker, because browsers re-attach the fragment when they follow a redirect that has none of its own. A code in the query string can leak the same way if the redirect passes it along, or through the `Referer` header or analytics on the page it lands on. Either way, that is account takeover. In 2026 advisories, Feathers (CVE-2026-27191) appended a `redirect` value to the site's origin, so `@attacker.example` turned the origin into a login on the attacker's host and sent the access token there. Ech0 checked only the scheme and host of redirect URIs, so a one-time login code could be sent to any page on an allowed host and leak from there, an open redirect being one way. In Traccar (CVE-2026-25649) the identity provider itself sent codes to any `redirect_uri`, the same failure without needing an open redirect at all. Open redirects also defeat SSRF allow-lists that follow redirects, and `javascript:` destinations can turn some client-side redirects into XSS.

## Prevention
- Don't take the destination from the request at all when you can: redirect to a fixed page, or accept a short ID that maps to a server-side list of URLs.
- When the target only needs to be a page on your own site, accept only a local path: it must start with a single `/`, must not start with `//` or `/\`, and must not contain control characters. Prefer the framework's helper where one exists, such as `Url.IsLocalUrl` and `LocalRedirect` in ASP.NET Core.
- When external destinations are genuinely needed, parse the URL with a real URL parser and compare the scheme and the exact host against an allow-list. Never compare prefixes or substrings of the raw string.
- For OAuth and OIDC, register full redirect URIs and require an exact match, as RFC 9700 requires; use PKCE; and keep open redirectors off every host a redirect URI points to.
- For links to arbitrary user-supplied sites (comments, chat), show an interstitial "you are leaving this site" page instead of redirecting silently.

## Quiz
Q: An open redirect doesn't change any data on your server. Why is it still worth fixing?
- [ ] It isn't: the attacker only controls a link, not the server
- [ ] Because it lets the attacker read the victim's cookies for your domain
- [x] It lends your trusted domain to phishing links and can forward OAuth codes or tokens to the attacker
- [ ] Because search engines penalise sites that redirect
> The redirect itself reveals no cookies, since the browser doesn't send your cookies to the attacker's host. The damage comes from trust and chaining: the link really starts with your domain, and anything the browser is carrying when it is redirected, such as an OAuth code in the query or a token in the fragment, goes along to the attacker.

Q: A developer validates `next` with `next.startsWith("https://shop.example")`. Which value gets past the check and still leaves the site?
- [ ] `https://shop.example/account`
- [x] `https://shop.example.evil.net/` (or `https://shop.example@evil.net/`)
- [ ] `/account`
- [ ] `https://shop.example:443/cart`
> A string prefix says nothing about the host. `shop.example.evil.net` is a subdomain of `evil.net`, and in `https://shop.example@evil.net/` everything before `@` is userinfo, so the browser connects to `evil.net`. Parse the URL and compare the host exactly, or accept only local paths.

Q: The check is now "accept `next` only if it starts with `/`". Why is that still not enough?
- [ ] Paths starting with `/` can't contain query strings
- [ ] It is enough: a path starting with `/` always stays on the same host
- [x] `//evil.example` and `/\evil.example` start with `/` but browsers read them as links to another host
> `//host/path` is a protocol-relative URL: the browser keeps the current scheme and switches host. Browsers also treat a backslash like a slash in http(s) URLs and strip tabs and newlines, so `/\evil.example` and `/<tab>/evil.example` behave the same. Reject a leading `//` or `/\` and any control characters, or use a framework helper that does this.

Q: An identity provider accepts any `redirect_uri` that starts with `https://app.example/`. The app has an open redirect at `/logout?next=`. What should change to stop authorization codes from being stolen?
- [ ] Nothing: the attacker can't register a redirect URI on `app.example`
- [ ] Use the implicit flow so no authorization code is issued
- [x] Register exact redirect URIs and compare them exactly, and fix the open redirect as well
> With prefix matching, `https://app.example/logout?next=https://evil.example` is an accepted redirect URI. If the attacker also asks for the response in the fragment (`response_mode=fragment`, where the provider supports it), the browser re-attaches that fragment when the logout page redirects, so the code arrives at the attacker's page. The implicit flow is worse, because the access token itself travels in the fragment. RFC 9700 requires exact matching, and also asks for PKCE and no open redirectors.
