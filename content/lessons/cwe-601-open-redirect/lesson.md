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
  Sources for the incident in Impact (EvilProxy phishing via an Indeed.com open redirect, 2023):
  https://www.menlosecurity.com/blog/evilproxy-phishing-attack-strikes-indeed (Menlo Labs; detected July 2023; t.indeed.com redirect to an EvilProxy page imitating the Microsoft 365 login; Indeed notified)
  https://www.scworld.com/news/us-execs-targeted-in-evilproxy-recruitment-phishing-campaign (published 3 Oct 2023; senior executives in banking and financial services, insurance, property management, real estate and manufacturing; mostly US)
  https://securityaffairs.com/151897/cyber-crime/phishing-campaign-indeed-flaw.html (reverse proxy steals session cookies, bypassing non-phishing-resistant MFA)
  https://www.techrepublic.com/article/new-evilproxy-phishing-attack-targets-executives (summary of the same report)
  Browser behaviour: "//host" is a protocol-relative URL; WHATWG URL parsing treats "\" like "/" for http(s) and strips tab/CR/LF, so "/\host" and "/\t/host" also leave the site.
-->
# CWE-601
order: 32
name: URL Redirection to Untrusted Site ('Open Redirect')
short: Open Redirect
category: Web & Requests

## Summary
An open redirect is your website acting as a very polite doorman who will walk any visitor to any address written on a sticky note, including the sticky notes the attacker wrote. The application reads a destination from the request, usually a `?next=`, `?returnUrl=` or `?redirect_uri=` parameter, and sends the browser there without checking where "there" is.

A walk-through: the classic spot is "log in, then go back to where you were". `https://shop.example/login?next=/cart` is genuinely handy. Mallory emails her victims this instead:

`https://shop.example/login?next=https://shop-example.evil.net/login`

Everything about it looks right. The link really is `shop.example`, the mail filter trusts it, and the victim logs in on the real, padlocked, genuine login page. Then the server obediently answers `302 Location: https://shop-example.evil.net/login`, and the browser lands on Mallory's pixel-perfect copy, which says "Session expired, please log in again". Most people sigh and type their password a second time. That one goes to Mallory. Your site never got hacked; it just lent her its good name for a few seconds.

The fix sounds simple ("only allow our own site") and is where most teams trip, because browsers are generous about what counts as a URL. `//evil.example` is a protocol-relative link to another host. Browsers treat `/\evil.example` the same way and silently drop tabs and newlines, so `/<tab>/evil.example` works too. And `https://shop.example@evil.example` looks like your domain but is a URL whose *host* is `evil.example`: everything before the `@` is just a username. A check written with `startsWith` or `contains` on the raw string almost always has a bypass.

## Impact
On its own, an open redirect launders phishing links: the attack starts on a domain that users, mail filters and link scanners trust. Chained with a login flow, it gets much worse.

OAuth and single sign-on deliver authorization codes and tokens to a `redirect_uri`. If the identity provider only checks that this URI is *somewhere on* your domain, the attacker can name your open redirect as the "callback". The provider hands the code to your redirect, and your redirect hands it to the attacker. A token in the URL fragment (the implicit flow, or `response_mode=fragment`) survives the hop, because browsers re-attach the fragment when they follow a redirect that has none of its own. A code in the query string can leak the same way if the redirect passes it along, or via the `Referer` header or analytics on the page it lands on. Either way, that's account takeover. This keeps happening: in 2026, Feathers (CVE-2026-27191) glued a `redirect` value onto the site's origin, so `@attacker.example` turned the origin into a username and sent the access token to the attacker's host, and Traccar's identity provider (CVE-2026-25649) sent codes to any `redirect_uri` at all. Open redirects also defeat SSRF allow-lists that follow redirects, and a `javascript:` destination can turn some client-side redirects into XSS.

A real incident: in July 2023, Menlo Security spotted a phishing campaign aimed at senior executives, mostly at US companies in banking, insurance, real estate and manufacturing. The emails contained a link on `t.indeed.com`, the job site's own domain, which worked as an open redirect and forwarded the target to a fake Microsoft 365 login page. The fake page was built with EvilProxy, a phishing kit that sits between the victim and the real Microsoft login and passes everything through, so it captures the session cookie after the victim completes their MFA prompt. Indeed was notified. The lesson for everyone else: the attackers didn't need to break into Indeed. They needed one URL on a trusted domain that would say "sure, go wherever you like".

## Prevention
- Don't take the destination from the request at all when you can: redirect to a fixed page, or accept a short ID that maps to a server-side list of URLs (`?next=cart` means `/cart`, and nothing else).
- When the target only needs to be a page on your own site, accept only a local path: it must start with a single `/`, must not start with `//` or `/\`, and must not contain control characters. Prefer the framework's helper where one exists, such as `Url.IsLocalUrl` and `LocalRedirect` in ASP.NET Core.
- When external destinations are genuinely needed, parse the URL with a real URL parser and compare the scheme and the exact host against an allow-list. Never compare prefixes or substrings of the raw string.
- For OAuth and OIDC, register full redirect URIs and require an exact match, as RFC 9700 requires; use PKCE; and keep open redirectors off every host a redirect URI points to.
- For links to arbitrary user-supplied sites (comments, chat), show an interstitial "you are leaving this site" page instead of redirecting silently.

## Quiz
Q: An open redirect doesn't change any data on your server. Why is it still worth fixing?
- [x] It lends your trusted domain to phishing links and can forward OAuth codes or tokens to the attacker
- [ ] It isn't: the attacker only controls a link, not the server
- [ ] Because it lets the attacker read the victim's cookies for your domain
- [ ] Because search engines penalise sites that redirect
> "It's only a link" is exactly why it works: the link really starts with your domain, so users and mail filters trust it, as in the 2023 Indeed.com phishing campaign. And anything the browser carries through the redirect, such as an OAuth code in the query or a token in the fragment, goes along to the attacker. It does *not* leak your cookies, though: the browser never sends your domain's cookies to the attacker's host. Search rankings are beside the point.

Q: A developer validates `next` with `next.startsWith("https://shop.example")`. Which value gets past the check and still leaves the site?
- [ ] `https://shop.example/account`
- [ ] `/account`
- [ ] `https://shop.example:443/cart`
- [x] `https://shop.example.evil.net/` (or `https://shop.example@evil.net/`)
> A string prefix says nothing about the host. `shop.example.evil.net` is a subdomain of `evil.net`, and in `https://shop.example@evil.net/` everything before `@` is a username, so the browser connects to `evil.net`. The other three stay on your site: `/account` doesn't even pass this check, and `:443` is just the default HTTPS port of the real host. Parse the URL and compare the host exactly, or accept only local paths.

Q: The check is now "accept `next` only if it starts with `/`". Why is that still not enough?
- [ ] It is enough: a path starting with `/` always stays on the same host
- [x] `//evil.example` and `/\evil.example` start with `/` but browsers read them as links to another host
- [ ] Paths starting with `/` can't contain query strings, so `/search?q=x` breaks
> That assumption is the bug. `//host/path` is a protocol-relative URL: the browser keeps the current scheme and switches host. Browsers also treat a backslash like a slash in http(s) URLs and strip tabs and newlines, so `/\evil.example` and `/<tab>/evil.example` go the same way. Query strings are fine in a local path. Reject a leading `//` or `/\` and any control characters, or use a framework helper that does this.

Q: An identity provider accepts any `redirect_uri` that starts with `https://app.example/`. The app has an open redirect at `/logout?next=`. What should change to stop authorization codes from being stolen?
- [ ] Nothing: the attacker can't register a redirect URI on `app.example`
- [ ] Use the implicit flow so no authorization code is issued
- [x] Register exact redirect URIs and compare them exactly, and fix the open redirect as well
- [ ] Only fix the open redirect; prefix matching is fine once it's gone
> The attacker doesn't need to register anything: `https://app.example/logout?next=https://evil.example` already matches the prefix. If they also ask for the response in the fragment (`response_mode=fragment`, where supported), the browser re-attaches it when the logout page redirects, and the code lands on their page. The implicit flow is worse, since the access token itself travels in the fragment. And fixing only today's open redirect leaves the door open for the next one, or for any page on the host that leaks URLs via `Referer`. RFC 9700 requires exact matching, PKCE and no open redirectors.
