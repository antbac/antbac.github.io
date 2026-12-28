<!--
  Sources:
  https://cwe.mitre.org/data/definitions/294.html (Authentication Bypass by Capture-replay)
  https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/Webhook_Security_Cheat_Sheet.md (read in full text: a captured delivery carries a valid signature; reject outside a small tolerance, five minutes is the default in Stripe's libraries; keep IDs at least twice the tolerance; that short cache does not replace a persisted record kept across the retry period; Stripe retries for up to three days; answer a valid duplicate with 200; GitHub signs the raw body only, so X-GitHub-Delivery is not authenticated; NTP)
  https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md (webhook-id, webhook-timestamp and webhook-signature headers; the signature covers "id.timestamp.body"; the id stays the same across retries and serves as an idempotency key)
  https://www.rfc-editor.org/rfc/rfc6238#section-5.2 (TOTP: the verifier must not accept the same one-time password a second time)
  https://www.rfc-editor.org/rfc/rfc8470 (Using Early Data in HTTP: requests in TLS 1.3 0-RTT early data can be captured and replayed; confirmed through search results)
  Checked by running the examples with repeated copies of one message (Dec 2026): Flask + sqlite3, Express + better-sqlite3, Go with SQLite, Spring JdbcTemplate with SQLite (called directly, so without the @Transactional proxy) and C++ with a stubbed store and mac_ok. C# (Npgsql + Dapper on PostgreSQL 16) passed ten simultaneous copies and timestamps 400 seconds off either way.
  Sources for the incidents in Impact (confirmed through search results; the pages themselves could not be opened from the build environment):
  https://nvd.nist.gov/vuln/detail/CVE-2022-27254 (2018 Honda Civic: the remote keyless system sends the same RF signal for each door-open request; related to CVE-2019-20626)
  https://www.theregister.com/2022/03/25/honda_civic_hack and https://therecord.media/honda-downplays-vulnerability-allowing-hackers-to-lock-unlock-and-start-civics/ (remote start, about the hardware used, Honda's reply that it had not verified the report and had no plan to update older vehicles; that driving needs the immobilizer chip is Honda's own statement)
  https://nvd.nist.gov/vuln/detail/CVE-2026-28449 and https://advisories.gitlab.com/npm/openclaw/CVE-2026-28449/ (OpenClaw < 2026.2.25: Nextcloud Talk webhooks had a valid HMAC but no durable replay state; duplicates processed after the replay window expired or the process restarted)
  https://advisories.gitlab.com/npm/openclaw/GHSA-gcj7-r3hg-m7w6/ (OpenClaw < 2026.2.26: Twilio webhook replay detection keyed on an unsigned idempotency header)
  https://www.vulncheck.com/advisories/ncarlier-webhookd-through-1.22.1-signature-replay-authentication-bypass-across-hooks (webhookd through 1.22.1, CVE-2026-142244: signatures neither checked for freshness nor bound to the hook path, so a captured one works against another hook with chosen query parameters)
-->
# CWE-294
order: 52
name: Authentication Bypass by Capture-replay
short: Replay Attacks (Signed Webhooks)
category: Cryptography

## Summary
You write your neighbour a cheque for $50. The bank checks your signature, it's genuine, and it pays out. Now suppose your neighbour photocopies the cheque and comes back tomorrow, and the bank again checks only the signature. It's still genuine. It will be genuine every day until your account is empty. Banks solved this long ago, by numbering cheques and remembering which ones they have paid. A lot of software hasn't.

A signature answers two questions: **who** wrote this message, and **was it changed** on the way? It doesn't answer two others: **when** was it written, and **have I already acted on it?** A *replay attack* lives in that gap. The attacker doesn't forge or decrypt anything, and never learns the key. They record a valid message and send it again.

Walk-through: a payment provider tells a game shop about top-ups with a webhook, an HTTP request signed with a shared secret (an HMAC). Mallory buys $20 of credit, and the provider posts `{"wallet": "mallory", "amount": 2000}` with a valid signature. The shop checks the signature properly, in constant time, and adds $20. Mallory gets hold of a copy of that one request and sends it to the same public URL 500 times. Every copy has a correct signature, because every copy *is* the real message. She now has $10,020 in her wallet, and paid $20.

How does she get a copy, when the connection is encrypted? TLS protects the message on the wire, but not at the ends. Whole requests, signature header included, end up in debug logs, error trackers, support tickets and the "inspect my webhook" website somebody pasted into the settings last spring. And sometimes no attacker is needed: providers resend a webhook when they don't get an answer in time, so a slow server can replay its own payments.

The defence has two halves. **Freshness:** the sender includes the time in what it signs, and the receiver refuses anything more than a few minutes old. **Uniqueness:** every message has an ID, and the receiver records each ID it has processed and does nothing the second time. A time check alone still allows 500 copies within five minutes. An ID list alone works as long as you never forget an ID. In both cases the time and the ID must be covered by the signature; otherwise the attacker simply edits them.

Webhooks are only one example. The same reasoning applies to signed API requests, one-time login codes (the TOTP standard says a code must not be accepted twice) and anything with a remote control.

## Impact
The attacker can repeat whatever the captured message does: add credit, ship an order, extend a subscription, start a deployment, open a door. The logs show only valid, correctly signed requests, so the first person to notice is often whoever does the accounts.

A real incident you could try with a car: in March 2022, researchers published a replay attack on the **Honda Civic** (CVE-2022-27254). According to the CVE record, the key fob of the 2018 model sent the *same* radio signal every time it asked the doors to open. Anyone nearby with a laptop and a software-defined radio could record it once and play it back later to unlock the car, or even start the engine. Honda told reporters that it had not verified the report and had no plans to update older vehicles, and that driving away would still need the chip in a real key. The usual cure is a rolling code: a number that changes with every press, so that a signal the car has already accepted is worthless the second time.

The web has its own version, and 2026 supplied one advisory for almost every way to get it wrong. OpenClaw checked the signature on its Nextcloud Talk webhooks but kept no lasting record of what it had handled, so an old message was accepted again after a restart (CVE-2026-28449). For Twilio webhooks it did look for duplicates, but by an ID in a header that the signature didn't cover: change the header, and the copy looks new (GHSA-gcj7-r3hg-m7w6). And webhookd, a small server that runs scripts when a webhook arrives, checked neither the age of a signature nor which hook it was meant for, so a request captured from one hook could be used to run a different one (CVE-2026-142244).

## Prevention
- Use the provider's official library to verify webhooks. Where the provider signs a timestamp, a good library checks it along with the signature (Stripe's allow five minutes by default). Read the documentation to see whether yours does. Don't switch the time check off because a test fails: sign the test message with the current time.
- Record the ID of every processed message in the database, with a `UNIQUE` constraint, in the **same transaction** as the effect. Then either both happen or neither does, and two copies arriving at once can't both win (see CWE-362).
- Only trust an ID or timestamp that is covered by the signature. If the provider signs just the body, as GitHub does, a delivery ID in a header can be changed freely; use a unique ID from inside the body if there is one, or make the action harmless to repeat.
- Keep IDs for longer than the provider keeps retrying, which can be days. A retry has the same ID but may carry a fresh timestamp and signature, so the time check won't stop it. If no timestamp is signed at all, an old message never expires, so never delete its ID while the same secret is in use.
- Answer a duplicate with a success status such as `200` or `204`. An error makes the provider send it yet again.
- When you design the protocol yourself, sign the ID, the time, the body **and** the destination (method and path), or adopt a documented scheme such as [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md) and give every endpoint its own secret.
- For devices without a reliable clock, use a counter that only goes up, stored so that it survives a power cut, or a challenge: the receiver sends a random number and the sender signs it.
- Keep signature headers and webhook bodies out of logs, and synchronize server clocks with NTP so that the time window means something.
- Test it: capture one valid request, send it twice at once, again after a restart, and again ten minutes later. The effect must happen exactly once.

## Quiz
Q: A webhook handler verifies an HMAC over the body with a strong secret and a constant-time comparison, then adds credit to a wallet. An attacker has a copy of one old request but not the secret. What can they do?
- [ ] Change the amount in the copy and send it
- [ ] Work out the secret from the message and its signature
- [x] Send the copy again, unchanged, and have the credit added again
- [ ] Nothing, because an HMAC is only valid once
> The HMAC does its job: any change to the body breaks the signature, and a strong secret can't be computed from one example. But the unchanged copy is still a perfectly valid message, and nothing in an HMAC expires or counts. "Only once" is a rule your code has to add.

Q: A teammate says: "We only accept webhooks over HTTPS, so nobody can capture one." What is missing from that argument?
- [x] Requests can leak at the ends, for example through logs, error trackers and debugging tools
- [ ] HTTPS encrypts the body but sends the headers in clear text
- [ ] HTTPS only protects GET requests
- [ ] Nothing: TLS already prevents replays, so the handler is safe
> TLS encrypts headers and body for every method, and it normally stops someone on the network from replaying the encrypted traffic (the exception is TLS 1.3's optional 0-RTT "early data", which can be replayed). But it ends at your server. The decrypted request can be logged, forwarded or pasted into a ticket, and whoever finds it there can send it in a brand-new HTTPS connection of their own.

Q: A handler checks the signature, which covers the timestamp, and rejects everything older than five minutes. It does nothing else. Which attack still works?
- [ ] Sending a captured request again the next day
- [ ] Sending a captured request with the timestamp changed to the current time
- [ ] None, because five minutes is too short to capture anything
- [x] Sending a captured request many times within the five minutes
> The next day the message is too old, and a changed timestamp no longer matches the signature. Inside the window, though, every copy is both genuine and fresh. That is why the time check needs a partner: a record of the IDs already processed.

Q: To stop duplicates, a handler remembers the value of the `X-Delivery-Id` header. The signature covers only the body. Why is that not enough?
- [ ] Headers are limited in length, so long IDs get cut off
- [x] The attacker can put a new value in the header, and the signature still matches
- [ ] Header names aren't case-sensitive, so `x-delivery-id` counts as a new message
- [ ] It is enough, as long as the ID is a random UUID
> Nothing vouches for that header, so the attacker sends the captured body with a new ID each time and every copy looks like a first delivery. How random the original ID was makes no difference. This was the flaw in OpenClaw's Twilio webhooks. Use an ID that the signature covers.

Q: The provider resends an event that your server has already processed. The signature is valid and the ID is in your table. What should the handler answer?
- [ ] `401`, because it is a replay
- [ ] `500`, so that the problem shows up in monitoring
- [x] `200` or `204`, without repeating the effect
- [ ] Nothing: close the connection without answering
> Most duplicates are innocent: your earlier answer got lost, so the provider is trying again. Success tells it to stop. An error or silence looks like another failed delivery, so it keeps resending, and may even disable your webhook in the end.
