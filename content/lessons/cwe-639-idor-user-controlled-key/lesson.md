<!--
  Sources for the incident in Impact (First American Financial, 2019):
  https://krebsonsecurity.com/2019/05/first-american-financial-corp-leaked-hundreds-of-millions-of-title-insurance-records/ (~885 million files back to 2003; no authentication; change one digit in the URL; sequential document numbers)
  https://www.axios.com/2019/05/24/first-american-mortgage-data-exposure-leaked-885-million-files
  https://www.sec.gov/news/press-release/2021-102 (June 2021 settlement, $487,616 penalty; security staff had found the flaw months earlier and not fixed it)
  OWASP API Security Top 10 2023, API1 Broken Object Level Authorization:
  https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/
  CWE entry:
  https://cwe.mitre.org/data/definitions/639.html
-->
# CWE-639
order: 24
name: Authorization Bypass Through User-Controlled Key
short: IDOR (User-Controlled Key)
category: Access Control

## Summary
Also known as IDOR (Insecure Direct Object Reference), and in API circles as BOLA (Broken Object Level Authorization). The user sends an ID, the server fetches the record with that ID, and nobody asks whose record it is. It's a cloakroom that hands over whichever coat matches the number you say out loud, without looking at your ticket.

A walk-through: Alice logs in and opens her latest invoice at `https://shop.example/invoices/1043`. Curious, she changes the URL to `/invoices/1042`. The server runs `SELECT * FROM invoices WHERE id = 1042`, finds a row, and shows her Bob's name, address and order. She's logged in, so every check the code has passed. A ten-line script that counts from 1 to 1,000,000 downloads every invoice the shop has ever issued, politely, one request at a time.

IDs turn up in more places than the URL: request bodies (`{"from_account": 5531, "amount": 100}`), query strings (`?user_id=88`), hidden form fields, headers, file names (`/exports/report-88.pdf`) and nested paths. `/orgs/7/projects/42` is a classic: the code confirms Alice belongs to organisation 7, then loads project 42 by its ID alone, and project 42 belongs to organisation 9. Reads are bad. Updates and deletes (`PUT /addresses/1042`, `DELETE /orders/1042`) are worse.

## Impact
Anyone with an account (or, if authentication is also missing, anyone at all) can read, change or delete other users' records just by changing a number: horizontal privilege escalation, at the speed of a `for` loop. It tops the OWASP API Security Top 10 as API1:2023, because almost every API takes object IDs from the client.

A real incident: in May 2019, KrebsOnSecurity reported that the website of **First American Financial**, a large US title insurance company, exposed about 885 million documents going back to 2003: bank account numbers and statements, mortgage and tax records, Social Security numbers, wire transfer receipts and driver's licence images. Each document had a link with a number in it, the numbers appeared to be sequential, and no login was required, so anyone with one valid link could see other people's documents by changing a single digit. In 2021 the US Securities and Exchange Commission fined the company $487,616, finding that its security staff had discovered the flaw months before the news broke and hadn't fixed it.

## Prevention
- Scope every lookup by the current user or tenant, taken from the session, never from the request: `WHERE id = ? AND owner_id = ?`. Then records that aren't yours simply don't exist from your point of view.
- Do it for every operation, not just reads: updates, deletes, downloads, and IDs in request bodies and nested paths (check that project 42 really belongs to organisation 7).
- Return 404 for records the user may not see, so the response doesn't confirm that ID 1042 exists.
- Use framework support so it can't be forgotten: EF Core global query filters, Django or Rails queries that start from `request.user.invoices`, policy objects, or row-level security in the database.
- Random IDs (UUIDs) make guessing harder, but they leak in URLs, emails, logs and shared links. Treat them as defence in depth, not as access control.
- Test with two accounts: log in as Alice, replay her requests with Bob's IDs, and expect 404 every time.

## Quiz
Q: The team switches invoice IDs from `1043` to UUIDs like `3f2b9c1e-…`. Is the IDOR fixed?
- [ ] Yes, there are 2¹²² possible UUIDs, so nobody can guess a valid one
- [ ] Yes, as long as the API also rate-limits requests per user
- [x] No, IDs still leak (shared links, emails, logs, other API responses), and whoever has one can fetch the record; the server must still check ownership
- [ ] No, but moving the ID from the URL into a POST body would fix it
> Unguessable IDs stop the counting loop, but not someone who got the ID another way: a forwarded email, a screenshot, an API that lists IDs, a log file. Rate limiting slows enumeration down without stopping a targeted request. And a POST body is just as easy to edit as a URL. Only an ownership check on the server makes the ID harmless.

Q: `GET /orgs/7/projects/42` first checks that the user is a member of organisation 7, then runs `Project.find(42)`. What's wrong?
- [x] Project 42 might belong to organisation 9, and the code never checks; it should load the project by both its ID and organisation 7
- [ ] Nothing, the membership check already authorises every project under `/orgs/7`
- [ ] The organisation ID should be hashed so users can't change it
- [ ] Only a problem if project IDs are sequential
> The URL *says* project 42 is in organisation 7, but nothing enforces it: the attacker keeps their own organisation in the path and puts anyone else's project ID after it. Query `WHERE id = 42 AND org_id = 7`. Hashing the organisation ID doesn't help (the attacker uses their own, valid one), and random project IDs only change how the attacker finds the ID, not whether the code checks it.

Q: Which query makes `/invoices/<id>` safe?
- [ ] `SELECT * FROM invoices WHERE id = ?`, then hide the invoice in the template if it belongs to someone else
- [ ] `SELECT * FROM invoices WHERE id = ? AND owner_id = ?`, with `owner_id` taken from a `?owner=` query parameter
- [ ] `SELECT * FROM invoices WHERE id = ?`, as long as the `id` parameter is bound safely to prevent SQL injection
- [x] `SELECT * FROM invoices WHERE id = ? AND owner_id = ?`, with `owner_id` taken from the logged-in user's session
> Ownership must come from something the attacker can't edit: the server-side session. A `?owner=` parameter just moves the IDOR to another field (the attacker sends Bob's ID twice). Hiding data in the template is the same mistake as hiding a button: the record was already loaded, and it often leaks through JSON or an error. Parameterized queries stop SQL injection, which is a different bug: a perfectly safe query can still return the wrong person's invoice.
