<!--
Sources for the incident in Impact (Facebook contact importer scraping, 533 million users):
- https://about.fb.com/news/2021/04/facts-on-news-reports-about-facebook-data/ (Facebook: scraped with the contact importer before September 2019)
- https://www.axios.com/2021/04/03/facebook-data-533-million-leak (533 million users, phone numbers; issue "found and fixed" in August 2019)
- https://www.dataprotection.ie/en/news-media/press-releases/data-protection-commission-announces-decision-in-facebook-data-scraping-inquiry (EUR 265 million fine, GDPR Article 25, November 2022)
- https://techcrunch.com/2022/11/28/facebook-gdpr-penalty
CWE entry:
- https://cwe.mitre.org/data/definitions/770.html
-->
# CWE-770
order: 25
name: Allocation of Resources Without Limits or Throttling
short: Unlimited Resource Allocation
category: Info & Resources

## Summary
Every request costs your server something: memory, CPU time, database rows, threads, open connections, disk, or a line on the cloud bill. This weakness is letting the client decide how much, with no ceiling. It's an all-you-can-eat buffet where the customer also gets to decide the size of the plate, and one of them has brought a wheelbarrow.

Here's the most common version. The item list takes `?limit=50` and passes it straight to the database. The attacker sends `GET /api/items?limit=100000000`, and the server dutifully loads the whole table into memory, turns it into one giant JSON string, and falls over. They don't need a botnet: ten of those requests in parallel will do. Some libraries make it sneakier: in MongoDB, `limit(0)` means *no limit*, so even `?limit=0` returns everything.

The same mistake hides in other places. A JSON body limit of 50 MB means each request can make the server parse 50 MB. A `Content-Length` header that a C server trusts for `malloc` lets the client choose how much memory to reserve. And "resources" include *attempts*: a login form or a six-digit code with no rate limit lets an attacker try every possible guess, and a search or "find friends" feature with no throttling lets them copy your whole user base one query at a time.

## Impact
Denial of service is the obvious one: out-of-memory crashes, an exhausted database or connection pool, threads all stuck on one slow request. On metered cloud services it also means a surprise bill. Missing throttling also turns ordinary features into tools for password guessing, brute-forcing codes, sending spam through your "invite a friend" form, and scraping data.

A real case: before September 2019, attackers fed Facebook's contact importer, the "find your friends from your phone's contacts" feature, with huge lists of phone numbers and collected the profile that matched each one. Each lookup was a normal feature doing its job; the problem was that nothing stopped it being done hundreds of millions of times. Facebook says it found and fixed the issue in August 2019, but in April 2021 the collected data turned up on a hacking forum: phone numbers and profile details of about 533 million users. In November 2022, Ireland's Data Protection Commission fined Meta €265 million over it under the GDPR's "data protection by design" rules.

## Prevention
- Put an upper bound on every size the client influences: page size, body size, upload size, number of items in a list, string length, nesting depth. Clamp to a maximum (`min(limit, 100)`) and reject nonsense such as negatives and zero rather than passing it on.
- Paginate with a stable sort, instead of ever returning "everything".
- Rate-limit per user, account and IP, and be strictest on what's expensive or worth guessing: login, password reset, one-time codes, search, sign-up and anything that sends email or SMS.
- Use bounded queues, connection pools and thread pools, with timeouts on reads, queries and outgoing calls, so slow clients can't hold resources forever.
- Stream large data (files, exports) instead of loading it all into memory, and set budget alerts so a runaway bill is noticed in hours, not at the end of the month.

## Quiz
Q: `GET /api/items?limit=100000000` makes the server build a list of every row in the table. What's the right fix?
- [ ] Add more RAM to the server
- [ ] Validate that `limit` is a number
- [x] Clamp `limit` to a maximum (for example 100) and paginate
- [ ] Cache the response so the second request is fast
> More RAM only moves the limit: the attacker adds a zero. `100000000` *is* a number, so type checks alone don't help. Caching doesn't help either, since the first request still builds the giant list, and the attacker can vary other parameters to skip the cache. Every size the client controls needs an upper bound on the server.

Q: Which of these is also a CWE-770 problem?
- [x] A password reset that emails a six-digit code and lets anyone submit guesses with no limit
- [ ] Storing passwords with bcrypt
- [ ] An API that requires HTTPS
- [ ] A page that shows a maximum of 20 search results
> Attempts are a resource too: a six-digit code has one million possibilities, which an unthrottled script can try in minutes to hours. Limit attempts per code and per account, and expire codes quickly. bcrypt and HTTPS are security controls, and a 20-result page is exactly the kind of limit this lesson asks for.

Q: An API rate-limits each IP address to 100 requests per minute on `/login`. What's the weakness that remains?
- [ ] None, rate limiting by IP is complete protection
- [ ] The limit should be per second instead of per minute
- [x] An attacker with many IP addresses (a botnet or cloud proxies) can still try many passwords per account, so also limit per account
> IP limits are a good start but cheap to spread out: 1,000 IP addresses give 100,000 guesses a minute. A shorter window doesn't change that maths. Add limits per account (with growing delays, or a CAPTCHA after several failures), and watch for one password tried against many accounts.

Q: Why is a JSON body limit of `50mb` on every API endpoint a problem, even if no endpoint needs more than a few kilobytes?
- [ ] It isn't, because the limit only matters if someone actually sends 50 MB
- [x] Each request can make the server read and parse up to 50 MB, so a handful of parallel requests can use gigabytes of memory and CPU
- [ ] It only matters on endpoints that accept file uploads
> "Only if someone sends it" is exactly what an attacker will do, and they can send a huge body to *any* route that parses JSON, not just uploads. Parsing turns those bytes into objects that take even more memory than the raw text. Set a small default (such as `100kb`) and raise it only on the specific route that needs more, like an upload endpoint.
