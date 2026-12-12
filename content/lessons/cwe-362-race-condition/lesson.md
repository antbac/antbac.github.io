<!--
  Sources:
  https://cwe.mitre.org/data/definitions/362.html (Race Condition) and https://cwe.mitre.org/data/definitions/367.html (TOCTOU)
  https://portswigger.net/research/smashing-the-state-machine (James Kettle, Black Hat USA 2023: single-packet attack, limit-overrun and multi-endpoint races, "predict, probe, prove")
  https://portswigger.net/research/the-single-packet-attack-making-remote-race-conditions-local
  https://portswigger.net/web-security/race-conditions
  https://nvd.nist.gov/vuln/detail/CVE-2026-31824 (Sylius: promotion/coupon usage limits checked during validation, incremented later at order completion, no DB locking; fixed in 1.9.12 … 2.2.3)
  GHSA-9rh9-hf3w-9fgg / CVE-2026-47741 (shopper/framework: order created before the discount usage counter was checked and incremented; fixed in 2.8.0)
  Bagisto cart-rule race (single-use coupons redeemed multiple times; fixed in 2.3.16 / 2.4.1)
  Egor Homakov, "Hacking Starbucks for unlimited coffee" (2015): concurrent gift-card balance transfers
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
Most business rules are written as two steps: **check** something ("is this coupon unused?", "is the balance high enough?", "has this user already voted?") and then **act** on it ("mark it used", "subtract the amount", "record the vote"). Each step is correct on its own. The bug is the gap between them. A web server handles many requests at once, so two requests can both run the check before either one runs the act. Both see "unused", both apply the discount, and the single-use coupon has been used twice. Security researchers call this a *limit overrun*. The window is often only a few milliseconds, which used to make these bugs look theoretical. In 2023 James Kettle (PortSwigger) published the **single-packet attack**: the attacker sends 20–30 HTTP/2 requests but holds back the last bit of each one, then releases all of those final pieces in one TCP packet, so the requests complete together and network jitter no longer spreads them apart (in Kettle's measurements, a median spread of about 1 ms). Burp Repeater ("Send group in parallel") and the Turbo Intruder extension both implement it. Walk-through: a shop lets each customer redeem a 50 % welcome coupon once. The handler runs `SELECT used FROM coupons WHERE code = ?`, sees `false`, applies the discount, then runs `UPDATE coupons SET used = true`. The attacker fills a cart, sends the redeem request 25 times in one packet, and the discount is applied several times. The same pattern appears with files: a privileged program checks `access(path)` and later calls `open(path)`, and an attacker swaps the file for a symlink in between. That variant is called TOCTOU (time-of-check to time-of-use, CWE-367). The fix is to make the check and the act **one atomic operation**: a conditional `UPDATE … WHERE used = false` and a look at how many rows changed, a unique constraint, a row lock, or an operation on the already-opened file.

## Impact
Limit overruns turn one-time or bounded actions into unbounded ones. Attackers redeem gift cards and coupons repeatedly, withdraw or transfer more money than an account holds, cast multiple votes or ratings, bypass rate limits and "3 attempts" lockouts by sending all attempts at once, and claim invitation or referral rewards several times. In 2015 Egor Homakov showed that transferring a Starbucks gift-card balance to another card in parallel requests credited it twice. In 2026 the open-source e-commerce frameworks Sylius (CVE-2026-31824, CVSS 8.2 in its GitHub advisory, 5.9 by NVD), shopper/framework (CVE-2026-47741) and Bagisto all shipped fixes for coupon and promotion usage limits that concurrent checkouts could exceed. Sylius checked the counter during validation and incremented it only at order completion, with no lock in between. TOCTOU races on files let local attackers make privileged programs read or write files they choose, and races also reach the kernel: "Dirty COW" (CVE-2016-5195) was a race in Linux copy-on-write handling that gave root. These bugs pass every functional test, because tests send one request at a time.

## Prevention
- Make check and act a single atomic statement: `UPDATE … SET used = true WHERE id = ? AND used = false`, or `SET balance = balance - ? WHERE id = ? AND balance >= ?`, then treat "0 rows affected" as a refusal.
- Let the database enforce "only once" with a `UNIQUE` constraint (for example on `(user_id, reward_id)`) and handle the duplicate-key error, instead of checking with `SELECT` first.
- When several rows or steps must change together, use a transaction with a row lock (`SELECT … FOR UPDATE`), optimistic locking (a version column, such as JPA `@Version`), or `SERIALIZABLE` isolation with retries. The default isolation level alone does not prevent a read-then-write race: neither `READ COMMITTED` (the default in PostgreSQL, Oracle and SQL Server) nor MySQL InnoDB's default `REPEATABLE READ`.
- Don't keep the authoritative counter in application memory or a per-process cache; several workers or instances will each have their own copy. If you must coordinate outside the database, use an atomic primitive such as Redis `INCR` or `SET NX`.
- For files, don't check a path and then use it. Open the file first and check the open descriptor (`fstat`), use `O_NOFOLLOW` and `O_EXCL`, or drop to the caller's privileges before `open` so the kernel does the check at the moment of use.
- Accept idempotency keys on payment-like endpoints so a retried or duplicated request is processed only once.
- Test for it: fire the same request 20–50 times concurrently (Burp Repeater "send group in parallel" or Turbo Intruder's single-packet template) against every endpoint that enforces a limit, and check the resulting state.

## Quiz
Q: A handler runs `SELECT used FROM coupons WHERE code = ?`, returns an error if `used` is true, and otherwise applies the discount and runs `UPDATE coupons SET used = true`. Each line is correct. Why is the coupon still not single-use?
- [ ] The `SELECT` is vulnerable to SQL injection
- [x] Two concurrent requests can both read `used = false` before either one writes `true`, so both apply the discount
- [ ] The database caches the `SELECT` result for a few seconds
> The check and the act are separate steps with a gap between them. Any number of requests that arrive inside that gap all pass the check.

Q: Which change closes the race in the coupon handler above?
- [ ] Add `LIMIT 1` to the `SELECT`
- [ ] Move the `UPDATE` so it runs before the discount is applied, but keep the separate `SELECT` check
- [x] Run `UPDATE coupons SET used = true WHERE code = ? AND used = false` and only apply the discount if exactly one row was updated
> The conditional `UPDATE` is atomic: the database checks and sets the flag in one step while holding a lock on the row (or, in SQLite, the whole database), so only one request can change the row. Moving the update earlier narrows the window but keeps the separate check, so the race remains.

Q: Why did the "single-packet attack" make web race conditions much more practical to exploit?
- [ ] It disables the server's database locks
- [x] It completes 20–30 HTTP/2 requests with one final TCP packet, so they reach the application almost simultaneously and network jitter no longer spreads them apart
- [ ] It lets the attacker read the server's memory to see when the check runs
> Race windows of a millisecond or less were hard to hit when requests arrived spread out by network jitter. Completing all requests with the same packet removes the jitter, so even small windows can be hit reliably.

Q: A setuid-root program calls `access(path, W_OK)` to check that the *calling user* may write `path`, then calls `open(path, O_WRONLY)`. What can a local attacker do?
- [ ] Nothing, because `access` and `open` both check permissions
- [x] Pass a path to their own file, then replace it with a symlink to `/etc/passwd` between the two calls, so the program opens a file the attacker isn't allowed to write
- [ ] Make `access` return a negative number so the check is skipped
> This is time-of-check to time-of-use (TOCTOU). The check and the use look up the path separately, and the attacker controls what the path points to in between. Open with the caller's privileges, or check the opened descriptor instead of the path.

Q: A team stores each user's "free trial claimed" flag in an in-process dictionary and protects it with a mutex. The service runs as 8 container replicas. Is the race fixed?
- [ ] Yes, the mutex makes the check and the update atomic
- [x] No, each replica has its own dictionary and its own mutex, so concurrent requests routed to different replicas can still all claim the trial
- [ ] Yes, as long as the load balancer uses round-robin
> A lock only coordinates the threads that share it. Shared state across processes or machines needs a shared atomic primitive: a database constraint or conditional update, or something like Redis `SET NX`.
