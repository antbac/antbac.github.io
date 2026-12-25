<!--
  Sources:
  https://cwe.mitre.org/data/definitions/362.html (Race Condition) and https://cwe.mitre.org/data/definitions/367.html (TOCTOU)
  https://portswigger.net/research/smashing-the-state-machine (James Kettle, Black Hat USA 2023: single-packet attack, limit-overrun and multi-endpoint races, "predict, probe, prove")
  https://portswigger.net/research/the-single-packet-attack-making-remote-race-conditions-local
  https://portswigger.net/web-security/race-conditions
  https://nvd.nist.gov/vuln/detail/CVE-2026-31824 (Sylius: promotion/coupon usage limits checked during validation, incremented later at order completion, no DB locking; fixed in 1.9.12 … 2.2.3)
  GHSA-9rh9-hf3w-9fgg / CVE-2026-47741 (shopper/framework: order created before the discount usage counter was checked and incremented; fixed in 2.8.0)
  Bagisto cart-rule race (single-use coupons redeemed multiple times; fixed in 2.3.16 / 2.4.1)
  Incident in Impact (Starbucks gift cards, May 2015; checked Dec 2026):
  https://sakurity.com/blog/2015/05/21/starbucks.html (Egor Homakov, "Hacking Starbucks for unlimited coffee")
  https://www.securityweek.com/researcher-says-starbucks-threatened-him-over-gift-card-exploit/ (two simultaneous $5 transfers, recipient card at $15; fixed about 10 days after he tried to report it)
  https://www.geekwire.com/2015/security-researcher-exploits-flaw-to-load-starbucks-gift-cards-with-free-money/ ($15 of cards became $20; $16.70 spent in a store to verify)
  https://bobsullivan.net/cybercrime/starbucks-value-creation-gift-card-hack-adds-money-for-nothing-researcher-says/ (Starbucks called it "fraudulent activity")
  https://www.schneier.com/blog/archives/2015/05/race_condition_.html
  CVE-2016-5195 "Dirty COW": a race in the Linux kernel's copy-on-write handling
  https://www.postgresql.org/docs/current/transaction-iso.html (READ COMMITTED does not prevent lost updates on read-then-write)
  https://learn.microsoft.com/en-us/ef/core/saving/execute-insert-update-delete (ExecuteUpdateAsync)
  https://man7.org/linux/man-pages/man2/access.2.html (NOTES: using access() before open() creates a security hole)
  Audit (Dec 2026): https://portswigger.net/burp/documentation/desktop/tools/repeater/send-group (HTTP/2+: single-packet attack; HTTP/1: last-byte sync)
  https://dev.mysql.com/doc/refman/8.4/en/innodb-transaction-isolation-levels.html (InnoDB default is REPEATABLE READ)
  https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/transaction/annotation/Isolation.html (DEFAULT = the datastore's default)
  CVE-2026-31824 scores: GitHub CNA CVSS 3.1 8.2, NVD 5.9. Bagisto race is CVE-2026-121628.
  Search inspiration (Dec 2026): a run of 2026 e-commerce advisories for coupon and promotion usage limits bypassed with concurrent requests.
  The published site and some advisory hosts could not be fetched from the authoring sandbox; details above come from NVD, vendor advisories as summarized in search results, and the PortSwigger research.
-->
# CWE-362
order: 36
name: Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')
short: Race Condition (Check-then-Act)
category: Concurrency

## Summary
Most business rules come in two steps. First you **check** ("is this coupon unused?", "is there enough money?", "has this user voted yet?"), then you **act** ("mark it used", "subtract the amount", "record the vote"). Each step is correct on its own. The bug lives in the gap between them. A web server handles many requests at the same time, so two requests can both run the check before either one gets round to the act.

Think of a cinema with two box-office clerks and one paper seating chart. A customer asks clerk A for seat 12F; she glances at the chart, sees it free and starts printing the ticket. At that moment clerk B gets the same question, glances at the same chart, also sees 12F free, and prints a ticket too. Neither clerk did anything wrong, yet two people now own one seat. Replace the clerks with threads, the chart with a database row, and the seat with a single-use coupon, and you have CWE-362. Security researchers call this flavour a *limit overrun*.

Walk-through: a shop gives each customer one 50 % welcome coupon. The redeem handler runs `SELECT used FROM coupons WHERE code = 'WELCOME50'`, gets `false`, applies the discount, and finally runs `UPDATE coupons SET used = true`. The attacker fills a cart and sends the redeem request 25 times at once. Request 1 reads `false`. Requests 2 to 25 also read `false`, because request 1 hasn't written yet. All 25 apply the discount. Then all 25 dutifully write `used = true`, so the database ends up looking perfectly tidy, as if the rule had held.

The window is often only a few milliseconds, which used to make these bugs sound theoretical: network jitter spread the attacker's requests too far apart to land in it. In 2023 James Kettle of PortSwigger published the **single-packet attack**. The attacker sends 20 to 30 HTTP/2 requests but holds back the last piece of each one, then releases all the final pieces in a single TCP packet, so the server receives every request complete at the same moment (in Kettle's measurements, a median spread of about 1 ms). Burp Repeater ("Send group in parallel") and the Turbo Intruder extension both do this with a click, so "too small to hit" is no longer a defence.

The same bug appears with files. A privileged program checks `access(path)` ("may this user write here?") and then calls `open(path)`. In between, the attacker swaps the file for a symlink to `/etc/passwd`. This variant is called TOCTOU, time-of-check to time-of-use (CWE-367). The cure is the same everywhere: make the check and the act **one atomic operation**, so there is no gap to squeeze into. In a database that means a conditional `UPDATE … WHERE used = false` plus a look at how many rows changed, a unique constraint, or a row lock; with files, it means checking the file you actually opened.

## Impact
Limit overruns turn "once" into "as often as you can send it at the same time". Attackers redeem a coupon or gift card many times, spend or withdraw more money than an account holds, vote or review repeatedly, claim referral and sign-up bonuses several times, and get round "3 attempts, then locked" rules by sending 100 attempts before the counter catches up. The bugs pass every functional test, because tests send one request at a time, and the data often looks consistent afterwards, so nobody notices until the accountant does.

A real incident: in May 2015 the researcher Egor Homakov bought three Starbucks gift cards with $5 on each, and asked Starbucks.com to move $5 from one card to another twice at the same moment. Both transfers went through, but the source card only paid once: the receiving card showed $15, and his $15 of cards was now worth $20. He spent $16.70 in a store to prove the money was real, then topped his card up from his own credit card to cover it. By his account, Starbucks' reply was not a thank-you but a phone call mentioning "fraud" and "malicious actions", and the bug was fixed about ten days after he first tried to report it. Free coffee, cold reception.

The pattern is still everywhere. In 2026 the open-source e-commerce frameworks Sylius (CVE-2026-31824), shopper/framework (CVE-2026-47741) and Bagisto all shipped fixes for coupon and promotion limits that concurrent checkouts could exceed; Sylius checked the counter while validating the order and only incremented it at completion, with no lock in between. Off the web, TOCTOU races let local users make privileged programs read or write files of their choosing, and races reach the kernel too: "Dirty COW" (CVE-2016-5195) was a race in Linux copy-on-write handling that gave attackers root.

## Prevention
- Make check and act a single atomic statement: `UPDATE … SET used = true WHERE id = ? AND used = false`, or `SET balance = balance - ? WHERE id = ? AND balance >= ?`, then treat "0 rows affected" as a refusal.
- Let the database enforce "only once" with a `UNIQUE` constraint (for example on `(user_id, reward_id)`) and handle the duplicate-key error, instead of checking with `SELECT` first.
- When several rows or steps must change together, use a transaction with a row lock (`SELECT … FOR UPDATE`), optimistic locking (a version column, such as JPA `@Version`), or `SERIALIZABLE` isolation with retries. The default isolation level alone does not prevent a read-then-write race: neither `READ COMMITTED` (the default in PostgreSQL, Oracle and SQL Server) nor MySQL InnoDB's default `REPEATABLE READ`.
- Don't keep the authoritative counter in application memory or a per-process cache; several workers or instances will each have their own copy. If you must coordinate outside the database, use an atomic primitive such as Redis `INCR` or `SET NX`.
- For files, don't check a path and then use it. Open the file first and check the open descriptor (`fstat`), use `O_NOFOLLOW` and `O_EXCL`, or drop to the caller's privileges before `open` so the kernel does the check at the moment of use.
- Accept idempotency keys on payment-like endpoints so a retried or duplicated request is processed only once.
- Test for it: fire the same request 20–50 times concurrently (Burp Repeater "send group in parallel" or Turbo Intruder's single-packet template) against every endpoint that enforces a limit, and check the resulting state.

## Quiz
Q: A handler runs `SELECT used FROM coupons WHERE code = ?`, refuses if `used` is true, and otherwise applies the discount and runs `UPDATE coupons SET used = true`. Every line is correct. Why can one coupon still be used many times?
- [ ] The `SELECT` is open to SQL injection, so the attacker can make it return `false`
- [ ] The database caches the `SELECT` result for a few seconds, so later requests see a stale value
- [x] Concurrent requests can all read `used = false` before any of them writes `true`, so all of them apply the discount
- [ ] It can't: the `UPDATE` sets `used = true`, so the second request is always refused
> The `?` placeholder makes this a parameterized query, so injection isn't the problem. Databases don't serve stale reads from a query cache like that; every request sees the current value, and the current value really is `false` until someone writes. "Always refused" is what happens when requests arrive one at a time, which is exactly what your tests do. Send 25 at once and they all pass the check before the first `UPDATE` lands.

Q: Which change actually closes the race in that coupon handler?
- [x] Run `UPDATE coupons SET used = true WHERE code = ? AND used = false` and apply the discount only if exactly one row changed
- [ ] Keep the `SELECT` check but move the `UPDATE` so it runs before the discount is applied
- [ ] Wrap the existing `SELECT` and `UPDATE` in a transaction at the database's default isolation level
- [ ] Add `LIMIT 1` to the `SELECT`
> The conditional `UPDATE` checks and sets the flag in one step while the database holds a lock on the row, so exactly one request can flip it and the rest see "0 rows changed". Moving the `UPDATE` earlier shrinks the window but keeps the separate check, so a single-packet burst still fits inside. A transaction at `READ COMMITTED` (or MySQL's `REPEATABLE READ`) doesn't stop two transactions both reading `false`; you'd need `SELECT … FOR UPDATE` or `SERIALIZABLE`. `LIMIT 1` changes how many rows are returned, not when.

Q: Why did the 2023 "single-packet attack" make web race conditions much more practical?
- [ ] It turns off the server's database locks for the duration of the attack
- [ ] It reads the server's memory to learn exactly when the check runs
- [ ] It sends thousands of requests per second, overwhelming the server until checks are skipped
- [x] It completes 20 to 30 HTTP/2 requests with one final TCP packet, so they arrive together and network jitter no longer spreads them apart
> The attacker controls nothing on the server: no locks are disabled and no memory is read. It isn't a flood either; 20 to 30 requests is a trickle, and a flood would add jitter, not remove it. The trick is timing. Before, requests left the attacker's machine together but reached the server milliseconds apart; finishing them all in one packet lines them up to within about a millisecond, which is enough to land in a tiny window.

Q: A setuid-root program calls `access(path, W_OK)` to check that the *calling user* may write `path`, then calls `open(path, O_WRONLY)`. What can a local attacker do?
- [ ] Nothing, because `access` and `open` both check permissions
- [x] Pass the path of their own file, then swap it for a symlink to `/etc/passwd` between the two calls, so root opens a file the attacker may not write
- [ ] Make `access` return a negative number so the check is skipped
- [ ] Only crash the program, because `open` fails if the file changed after `access`
> `open` does check permissions, but as root, so it allows everything; only `access` checks with the user's rights, and it checks a path that can change afterwards. The attacker can't choose what `access` returns, but doesn't need to: their own file passes honestly. `open` has no idea a check happened before it, so it happily follows the new symlink. Drop to the caller's privileges before `open`, or check the opened descriptor instead of the path.

Q: A team stores each user's "free trial claimed" flag in an in-memory dictionary protected by a mutex. The service runs as 8 container replicas. Is the race fixed?
- [ ] Yes, the mutex makes the check and the update atomic
- [ ] Yes, as long as the load balancer uses round-robin, because consecutive requests then go to different replicas
- [x] No: each replica has its own dictionary and its own mutex, so parallel requests that reach different replicas can all claim the trial
> A lock only coordinates the threads that share it, which here means one replica. Round-robin makes things worse, not better: it spreads the attacker's burst across all 8 dictionaries, none of which has heard of the others' claims. Shared state across processes or machines needs a shared atomic primitive: a database constraint or conditional update, or Redis `SET NX`.

Q: In the 2015 Starbucks case, two simultaneous transfers of $5 from card A to card B left B holding $15 while A had only paid $5 once. Which fix matches the lesson?
- [x] Debit the source with one conditional statement (`SET balance = balance - 5 WHERE id = A AND balance >= 5`) and credit the target only if that changed a row, inside the same transaction
- [ ] Rate-limit transfers to one per second per user
- [ ] Check the balance of card A twice, once before and once after crediting card B
- [ ] Show a confirmation dialog in the browser before every transfer
> The atomic debit is the only option that removes the gap: the second transfer finds the balance already at 0 and changes no rows. A per-user rate limit is usually itself a check-then-act counter, and it is easily dodged with two accounts or sessions, which is exactly what Homakov used. Checking twice just adds another check with its own gap. A confirmation dialog lives in the browser, and the attacker talks to the server directly.
