<!--
  Sources for the incident in Impact (Zeller & Felten, 2008):
  https://blog.citp.princeton.edu/2008/09/29/popular-websites-vulnerable-cross-site-request-forgery-attacks (the four sites, ING Direct account opening and transfer, MetaFilter takeover via lost password)
  https://www.theregister.com/2008/09/30/web_bug_bites_sites/ (ING Direct the most serious; fixed after a private report)
  https://darkreading.com/cyber-risk/csrf-flaws-found-on-major-websites (paper title, YouTube and MetaFilter fixed)
  Note: the often-retold 2007 "Gmail filter CSRF stole davidairey.com" story is left out on purpose; Google disputed that a Gmail bug was involved.
  CWE entry:
  https://cwe.mitre.org/data/definitions/352.html
-->
# CWE-352
order: 3
name: Cross-Site Request Forgery (CSRF)
short: Cross-Site Request Forgery (CSRF)
category: Web & Requests

## Summary
Your browser is a very loyal butler. Whenever *any* page asks it to send a request to `bank.example`, it adds your `bank.example` cookies without asking who's giving the order. CSRF is when a server treats "this request carries the user's session cookie" as proof that "the user meant to do this". The cookie only proves *whose browser* sent the request. It says nothing about *which page* told the browser to send it.

A walk-through: Alice is logged in to her bank in one tab. In another tab she opens `cute-cats.example`, which Mallory runs. Under the kittens, the page hides this:

`<form action="https://bank.example/transfer" method="post"><input name="to" value="mallory"><input name="amount" value="5000"></form><script>document.forms[0].submit()</script>`

The form submits itself the moment the page loads. Alice's browser sends `POST /transfer` with `to=mallory&amount=5000`, the butler attaches her session cookie, and the bank sees a perfectly normal transfer from a logged-in Alice. Mallory never learned Alice's password and never saw her cookie. She just borrowed Alice's browser for one click that Alice didn't make.

There's one thing Mallory *can't* do: read the bank's pages. The browser's same-origin policy lets her page *send* requests to the bank, but not see the replies. That gap is what the fix uses. Put an unguessable token in your own forms and require it back. Your page can read it, Mallory's can't, so her forged form arrives without it and gets a 403.

## Impact
Anything the victim can do with a single request, the attacker can make them do: transfer money, add an admin, turn off two-factor authentication, or change the account email. Changing the email is the favourite, because the attacker then clicks "forgot password" and the reset link lands in *their* inbox. The attacker never sees the response, but for a state-changing action the damage is already done.

A real incident: in September 2008, Princeton researchers **Bill Zeller and Ed Felten** published CSRF bugs on four big sites: ING Direct, YouTube, MetaFilter and The New York Times. The worst was the bank. A page the victim merely visited while logged in to ING Direct could open a new account in the victim's name and transfer the victim's money into an account the attacker controlled. On MetaFilter, a forged request could change the account's email address and then take the account over through "lost password". On YouTube it could act as the victim, for example adding friends and sending messages. The sites fixed the bugs after private reports. Not one of these attacks needed a stolen password.

## Prevention
- Require an anti-CSRF token on every state-changing request (synchronizer token, or a signed double-submit cookie). Another site can make the browser *send* a request but can't *read* your page to learn the token.
- Use your framework's built-in protection (Django, Rails, Spring Security, ASP.NET antiforgery, Flask-WTF) instead of writing your own. When it returns a 403 after a redesign, send the token from the new form; don't turn the check off.
- Set session cookies to `SameSite=Lax` (or `Strict`) so browsers leave them off cross-site POSTs. It's a strong second layer, not a replacement: it doesn't cover state-changing GETs, older browsers, or attacks from a sibling subdomain, which counts as the same "site".
- Never change state with `GET`. An `<img src>` tag fires a GET with no click at all, and `SameSite=Lax` still sends cookies on top-level GET navigation.
- For high-risk actions (changing the email or password, large transfers), also ask for the current password or a second factor. A forged request can't supply something only the user knows.

## Quiz
Q: Why doesn't "the request carries a valid session cookie" prove the user meant to send it?
- [ ] Session cookies can expire in the middle of the request
- [x] Browsers attach cookies automatically, even when another site triggers the request
- [ ] HTTPS can be intercepted, so the cookie may have been stolen
- [ ] The cookie might belong to a different browser tab
> Cookies are "ambient" credentials: the browser adds them to every request to your domain, whoever started it. CSRF doesn't steal the cookie, it *borrows* it, so HTTPS and cookie theft are beside the point. Expiry would make the request fail, not succeed. Tabs share one cookie jar, which is exactly why Mallory's tab can use Alice's bank session. Only something the attacker's page can't read, such as a CSRF token, proves the request came from your own page.

Q: A developer adds a CSRF check to every POST handler but leaves `GET /account/delete?confirm=yes` unchanged. What's the problem?
- [ ] Nothing, because browsers don't send cookies with GET requests
- [ ] Nothing, because `SameSite=Lax` blocks all cross-site requests
- [ ] Only a problem if the attacker can also read the response
- [x] Any page can trigger it with `<img src="https://app.example/account/delete?confirm=yes">`
> Browsers send cookies with GETs too, and an image tag fires one with no click. `SameSite=Lax` still sends cookies on top-level GET navigation, so even a plain link works. Reading the response doesn't matter: the account is gone either way. The rule: GET only reads, other methods write, and every write needs a CSRF token.

Q: A team's JSON API reads the session cookie and rejects anything that isn't `Content-Type: application/json`. They say "HTML forms can't send JSON, so we're safe from CSRF." What's the best response?
- [x] It's fragile: the protection depends on browser quirks and a parser that must never relax, so add a real token or custom-header check
- [ ] They're right, so CSRF tokens are unnecessary for any API
- [ ] They're wrong, because CORS lets any site read the API's responses by default
- [ ] It's fine as long as the API also uses HTTPS
> Forms can only send a few content types, and `fetch` with `application/json` triggers a CORS preflight the API won't approve, so this does block the textbook attack. But it relies on details no one promised to keep: a framework update that also accepts `text/plain` bodies, or a misconfigured CORS policy, quietly reopens the hole. CORS doesn't allow cross-site reads by default (that would be a different, worse bug), and HTTPS is irrelevant to CSRF. APIs that use a bearer token in a header instead of a cookie are immune, because nothing attaches that header automatically.

Q: Forms start failing with 403 "invalid CSRF token" after a redesign. What's the right fix?
- [ ] Disable CSRF protection for those routes until the release is out
- [ ] Accept the request if the token is missing but the session cookie is valid
- [ ] Put the token in a cookie and compare the cookie with itself
- [x] Make the new forms (or JavaScript calls) send the token the framework provides
> The 403 is the protection working: the new forms just aren't sending the token. Disabling the check or accepting a missing token reopens exactly the hole it exists for, and "temporarily" tends to last for years. A token that only lives in a cookie gets attached automatically, just like the session, so comparing the cookie with itself proves nothing. The token has to come back in the form body or a header, where only your own page could have put it.
