<!--
  Sources:
  https://cwe.mitre.org/data/definitions/524.html (Use of Cache Containing Sensitive Information)
  https://www.rfc-editor.org/rfc/rfc9111 (HTTP Caching: section 2, the cache key is at least method and target URI; section 3 and 3.5, a shared cache must not store "private" responses, nor responses to requests with an Authorization header unless a directive allows it; section 4.1, Vary; section 5.2.2.4, "no-cache" allows storing but requires revalidation; section 7.3, Set-Cookie does not inhibit caching)
  https://developers.cloudflare.com/cache/concepts/default-cache-behavior/ (caches by file extension, not MIME type; HTML and JSON not cached by default; private and no-store respected by default, unless an Edge Cache TTL rule overrides the headers)
  https://developers.cloudflare.com/cache/cache-security/cache-deception-armor/ (compares the URL's extension with the returned Content-Type; an origin Cache-Control header or an Edge Cache TTL rule may override it)
  https://github.com/varnishcache/varnish-cache/blob/master/bin/varnishd/builtin.vcl (vcl_req_cookie: requests with a Cookie are passed by default)
  https://www.fastly.com/blog/vcl-cookie-monster (Fastly's default VCL does not pass on Cookie; confirmed through search results only)
  https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/performance/caching/response.md (ResponseCache: header values; response caching middleware acts on them; method-level attributes override class-level ones)
  https://portswigger.net/research/gotta-cache-em-all (web cache deception through URL parsing differences, 2024; /hello/..%2fworld is resolved by some servers and not by others)
  https://flask-caching.readthedocs.io/ (cached() uses the request path as key by default; memoize() includes the arguments)
  Sources for the incidents in Impact (confirmed through search results; the pages themselves could not be opened from the build environment):
  https://store.steampowered.com/news/19852 (Valve's statement: 25 December 2015, 11:50 to 13:20 PST, about 34k users, caching rules deployed by a web caching partner during a DoS attack)
  https://www.engadget.com/2015/12/30/steams-christmas-privacy-issues-affected-34-000-users/ (billing and email addresses)
  https://blog.railway.com/p/incident-report-march-30-2026-accidental-cdn-caching (30 March 2026, 52 minutes, about 0.05% of domains, CDN disabled but GET responses cached; origin Cache-Control respected where present)
  https://www.securityweek.com/openai-patches-account-takeover-vulnerabilities-in-chatgpt/ and https://securityaffairs.com/144184/hacking/chatgpt-account-takeover-bugs.html (ChatGPT, March 2023: /api/auth/session with a .css path; first fix bypassed on other API paths; technique introduced by Omer Gil in 2017)
  https://github.com/honojs/hono/security/advisories/GHSA-6wqw-2p9w-4vw4 (opened; CVE-2026-24472: Hono before 4.11.7, cache middleware ignored Cache-Control private and no-store; Workers enforce them at platform level, Deno, Bun and Node.js rely on the middleware)
  Checked by running (Dec 2026): Flask 3 + Flask-Caching (path-only key shared between users, memoize separate per user), Express 5 (static files before the middleware keep their own header), Go 1.27 ServeMux ("GET /account/" answers /account/x.css, "GET /account/{$}" does not). C++ with stubbed helpers. The Java and C# examples were not run.
-->
# CWE-524
order: 54
name: Use of Cache Containing Sensitive Information
short: Private Pages in Shared Caches
category: Info & Resources

## Summary
A receptionist is tired of walking to the archive, so they start keeping photocopies. When somebody asks a question that was asked before, they hand over the copy. This works very well for "what are your opening hours?". Then Alice asks "what are my test results?", and ten minutes later Bob asks exactly the same question. Same words, so Bob gets the photocopy: Alice's results.

A **cache** is that receptionist. It stores an answer under a label, called the **cache key**, and gives the same answer to everyone whose request has the same key. The key is usually just the URL. That is fine as long as the answer depends only on the URL. As soon as it also depends on *who is asking* (a cookie, a session, a token), the key is missing something. Two kinds of cache get this wrong: the ones in your code (Redis, an in-memory dictionary, a caching decorator), and the **shared HTTP caches** in front of it, such as a CDN or a reverse proxy.

Walk-through 1, no attacker needed: a shop's account page is slow, so a developer caches `/account/invoices` for five minutes. In testing, with one test user, it's perfect. In production Alice opens the page at 9:00 and her invoices are stored. Bob logs in with his own password, opens the same URL at 9:02, and reads Alice's invoices. The login check worked. The cache just didn't know that it mattered.

Walk-through 2, on purpose: this is **web cache deception**. The shop's CDN stores anything whose URL ends in `.css`, `.js` or `.png`, because such files are normally the same for everyone. The shop's server, meanwhile, answers *every* address below `/account/` with the account page. Mallory sends Alice a link to `https://shop.example/account/x.css`. Alice clicks it while logged in. The server sees `/account/` and returns her account page; the CDN sees `.css` and stores it. Mallory then opens the same link, without logging in, and the CDN hands over the copy. Neither system is broken on its own. They just disagree about what the URL means.

The defence is to make "private" the default. Send `Cache-Control: private, no-store` with everything personal, let a shared cache store only what is explicitly marked public, and when you cache personal data in your own code, make the user's identity part of the key.

## Impact
Strangers see each other's names, addresses, orders and messages. If the stored response contains a session token or an API key, reading it can become taking over the account. The leak is also hard to investigate: requests answered by a cache never reach your server, so your own logs don't show who read what.

A real incident: on 25 December 2015, during a denial-of-service attack on the **Steam** store, a caching partner deployed new rules to take load off the servers. A configuration error made the cache serve pages generated for one customer to others. For about an hour and a half people opened their account page and saw a stranger's, with details such as billing and email addresses. Valve took the store offline and put the number of affected users at about 34,000. Nobody had broken in.

It still happens. On 30 March 2026 the hosting company **Railway** rolled out a change that, for 52 minutes, cached most `GET` responses on about 0.05% of its domains, all belonging to customers who had the CDN switched *off*. Logged-in pages may have been served to other visitors. According to Railway's report, `Cache-Control` headers from the application were respected, so an app that said `private` or `no-store` was protected from somebody else's mistake.

The deliberate version has worked against big names too. In March 2023 researcher Gal Nagli showed that adding a `.css` path to **ChatGPT**'s session address made its cache store the victim's access token. The first fix blocked caching for that one address, and another researcher soon found the same trick working on other API paths. Caching libraries can also be at fault: until version 4.11.7, the cache middleware of the web framework Hono ignored `private` and `no-store` (CVE-2026-24472). On Cloudflare Workers the platform still enforced them, but apps on Node.js, Deno and Bun relied on the middleware.

## Prevention
- Send `Cache-Control: private, no-store` on every response that depends on who is asking. Set it as the default for the whole application, and opt public pages and static files *out*, rather than the other way round.
- Don't confuse the directives: `no-cache` allows storing and only demands a check before reuse, `private` keeps the response out of shared caches but lets the browser keep it, and `no-store` means nobody should keep it.
- In application caches, put everything the answer depends on into the key: user or tenant ID, role, language, query parameters. Take the ID from the verified login (the session or a checked token), never from a parameter the user can change.
- Prefer caching the shared, public pieces (the product list) over caching whole pages that also contain a name or a CSRF token.
- Configure the CDN to follow the origin's `Cache-Control`. Avoid "cache everything" rules and rules based only on file extension, and switch on protection such as Cloudflare's Cache Deception Armor, which checks that the extension matches the content type. A CDN rule with a fixed lifetime can override both the header and that check, so look for those too.
- Answer unknown addresses with `404`. `/account/x.css` should not return the account page, so avoid catch-all routes on personal pages. Do this in addition to the header, not instead of it: caches and servers also disagree about encoded paths such as `/hello/..%2fworld`.
- Don't store responses that carry `Set-Cookie` in a shared cache: the next visitor would receive somebody else's session.
- Test with two accounts: open each personal page as Alice, then as Bob, then logged out, through the real CDN. Repeat with `/x.css` added to the address, and look at the `Age` and cache status headers.
- If it happens anyway, turn caching off, purge the cache, and invalidate any sessions and tokens that may have been stored.

## Quiz
Q: The server caches a page behind a login for five minutes, with only the URL path as the key. Alice opens it, and two minutes later Bob logs in on his own computer and opens it too. What does Bob see?
- [ ] His own page, because the login check runs before the cache
- [ ] An error, because the cached copy belongs to another session
- [x] Alice's page
- [ ] His own page, because every browser has its own cookies
> The login check only confirms that Bob is *a* valid user. After that the cache looks up the path, finds a copy and returns it. Bob's cookies do differ from Alice's, but the cache doesn't compare them, because they aren't part of the key.

Q: Which header should a page with personal data send to tell every cache not to keep a copy?
- [x] `Cache-Control: private, no-store`
- [ ] `Cache-Control: no-cache`
- [ ] `Cache-Control: public, max-age=0`
- [ ] None is needed: every cache skips pages that were requested with a cookie
> Despite its name, `no-cache` allows a cache to store the response; it only has to check with the server before using it again. `public` invites shared caches to store it. And the HTTP caching standard has a special rule for requests with an `Authorization` header but none for cookies. Some caches, such as Varnish, do skip requests with a cookie by default, but others don't, and such defaults are often changed. Don't rely on it.

Q: Mallory gets Alice to open `https://shop.example/account/x.css`. No such file exists. Why can this leak Alice's account page?
- [ ] The browser runs the page as a stylesheet and sends it to Mallory
- [ ] The `.css` ending makes the server skip the login check
- [ ] The link contains Alice's session cookie
- [x] The server answers with the account page, and the CDN stores it because the address looks like a static file
> Alice is logged in, so the server correctly shows her the page. The mistake is that it does so for an address that should be a `404`, while the CDN decides by the ending of the URL. After that, anyone who requests the same address gets the stored copy.

Q: Every user has a personal dashboard at `/dashboard`, and its content depends only on who is logged in. You want to cache the slow query behind it in Redis. Which key is safe?
- [ ] `"dashboard:" + ` the request URL
- [x] `"dashboard:" + ` the user ID from the session
- [ ] `"dashboard:" + ` the `userId` query parameter
- [ ] `"dashboard"`, with an expiry of only ten seconds
> The key must contain what the answer depends on, from a source the user can't change. The URL is the same for everyone. (If the dashboard also had filters, they would belong in the key *next to* the user ID.) A query parameter lets Mallory ask for Alice's entry by typing her ID. A short expiry makes the leak rarer, not impossible: on a busy site, many people ask within ten seconds.

Q: A teammate says: "We don't use a CDN, so we don't need `Cache-Control` headers." What is the best reply?
- [ ] They're right: the headers only talk to CDNs
- [ ] They're right, as long as the site uses HTTPS
- [x] Browsers and proxies read them too, and somebody may add or misconfigure a cache in front of the app later
- [ ] The headers are only needed on login pages
> Railway's customers had the CDN switched off, and for 52 minutes some of them had one anyway; apps that sent `private` or `no-store` were covered. The browser is a cache as well, which matters on a shared computer. HTTPS doesn't help, because a CDN or company proxy that decrypts the traffic can store what it sees.
