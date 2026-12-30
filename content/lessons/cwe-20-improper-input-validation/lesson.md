<!--
Sources for the incident in Impact (CVE-2010-5139, Bitcoin value overflow, block 74638):
- https://nvd.nist.gov/vuln/detail/CVE-2010-5139 (integer overflow, crafted transaction creates large amounts of bitcoins)
- https://bitcointalk.org/index.php?topic=823 (the original forum thread and the patch diff: per-output and total checks against 21,000,000 BTC)
- https://decrypt.co/39750/184-billion-bitcoin-anonymous-creator (184 billion BTC, two ~92 billion outputs, fixed within hours, chain reorganised)
- https://www.blockchain.com/btc/block/74638 (the block, 15 August 2010)
CWE entry:
- https://cwe.mitre.org/data/definitions/20.html
-->
# CWE-20
order: 18
name: Improper Input Validation
short: Improper Input Validation
category: Files & Data

## Summary
Every line of code quietly assumes things about its input: "the quantity is a small positive whole number", "the birth date is in the past", "the country code is two letters". Improper input validation is when nobody checks those assumptions at the door, so the rest of the code finds out the hard way. It's a bouncer who checks that you're holding *a card*, not that it's an ID, that it's yours, or that you're over 18.

Here's what the attacker sends. A shop's form posts `quantity=1`, and the server computes `total = price * quantity`. The attacker opens the browser's dev tools (or skips the browser and uses `curl`) and orders one $1,000 TV plus `quantity=-5` of the $200 headphones. The cart total is $1,000 − $1,000 = $0: a free TV, with the server doing the maths for them. Variations on the theme: `quantity=0.5`, `quantity=99999999999` (which overflows a 32-bit `int` somewhere downstream), or `quantity=abc`. In JavaScript `Number("abc")` is `NaN`, and since every comparison with `NaN` is false, the check `if (qty < 1 || qty > 100) reject()` waves it straight through, after which every total it touches becomes `NaN` too.

The `min="1"` on the HTML input and the dropdown that only offers 1 to 10 don't help: they run in the attacker's browser, and the attacker can edit them or not use a browser at all. Validation is only a security control when the server does it. It also has a job description with limits: it checks that data makes sense for *your business*, like a positive quantity or a real product ID. It doesn't make data safe for SQL or HTML. "O'Brien" is a perfectly valid surname and still contains a quote, so you still need parameterised queries and output encoding.

## Impact
Mostly logic abuse that costs money directly: negative quantities and prices, transfers of negative amounts (which move money the *other* way), coupons applied 50 times, dates that let a booking end before it starts. Malformed values also crash handlers with unhandled exceptions, and huge numbers or strings eat memory. Missing validation is also often the first step in another weakness on this site: the path that wasn't checked becomes path traversal, and the length that wasn't checked becomes a buffer overflow.

A real case: on 15 August 2010, block 74638 of the Bitcoin blockchain contained a transaction that created about 184 billion bitcoins, in a system designed never to hold more than 21 million. It had two outputs of roughly 92 billion BTC each. The software checked that a transaction didn't spend more than it received, but it didn't check that each output amount was within a sane range. Added together, the two huge amounts overflowed the 64-bit integer and wrapped round to a negative number, and a negative total passed the "outputs must not exceed inputs" check easily. Within hours, a patched client added exactly the missing checks (no single output, and no total, may exceed 21 million BTC), and the network abandoned the bad block. It's tracked as CVE-2010-5139. The lesson: validate each value's range, not just the sum the values add up to.

## Prevention
- Validate on the server, at the point where data enters (request handler, message consumer, file import). Client-side checks are for user experience only.
- Use allow-lists that describe what *is* allowed (`^[a-z0-9_]{3,20}$`, "one of `small`, `medium`, `large`"), not block-lists of characters you thought of. Reject invalid input with a 400; don't try to "fix" it.
- Check type, range, length and format, then parse the input into a typed value (an `int` from 1 to 100, a UUID, an enum) and use only that parsed value from then on, never the raw string.
- Enforce business rules on the server too: quantity ≥ 1, amount ≤ balance, end date after start date, one coupon per order. Check each value, not just the total.
- Prefer a schema library over hand-written `if`s: pydantic or marshmallow (Python), zod or Joi (JavaScript), Bean Validation (Java), DataAnnotations or FluentValidation (C#).
- Remember validation is not encoding: still use parameterised queries, output encoding and safe APIs, because valid data can contain quotes and angle brackets.

## Quiz
Q: A shop computes `total = price * quantity` and rejects the request if `quantity > 100`. Which request gets the attacker something for free?
- [ ] `quantity=100`, because it's the largest allowed value
- [ ] `quantity=1` with a modified `Content-Type` header
- [x] `quantity=-5` for a cheap item added next to an expensive one, cancelling out the total
- [ ] None, the upper limit makes the calculation safe
> The check only has an upper bound, so negative quantities pass and produce a negative line total that cancels out the rest of the cart. `quantity=100` is allowed and simply costs 100 times the price. Headers don't change the arithmetic. Validation needs both ends of the range: `1 <= quantity <= 100`.

Q: The quantity field is `<input type="number" min="1" max="10">`. Is that enough validation?
- [ ] Yes, browsers refuse to submit values outside the range
- [x] No, it's a usability feature; the server has to check the same rules again
- [ ] Yes, if the page is served over HTTPS
- [ ] No, but adding JavaScript validation on submit would make it enough
> The browser enforces `min` and `max` for well-behaved users only. An attacker edits the HTML in dev tools, or sends the request with `curl` and no browser at all. HTTPS only protects the request in transit from third parties, not from the person sending it, and JavaScript runs on the attacker's machine just like the HTML attributes do.

Q: A sign-up form needs a username. Which validation is the most robust?
- [ ] Reject usernames containing `<`, `>`, `'` or `;`
- [ ] Accept anything, and strip `<script>` from the value before saving
- [ ] Accept anything up to 20 characters
- [x] Accept only `^[a-z0-9_]{3,20}$` and reject everything else with an error
> An allow-list describes what's valid, so anything you didn't think of is rejected by default. A block-list misses characters (backticks, Unicode lookalikes, `%00`) and every new context brings new ones. Stripping `<script>` is easy to dodge (`<scr<script>ipt>`) and silently changes the data. A length limit alone says nothing about the content. Even with the allow-list, still encode output and parameterise queries.

Q: A batch payment API checks that the *sum* of all amounts in a request is at most the user's balance. What does that miss?
- [x] Individual negative amounts: paying `+1000` to yourself and `-1000` to a victim sums to 0 and passes
- [ ] Nothing, if the sum is within the balance every payment is covered
- [ ] Only that very large batches could be slow to process
- [ ] Rounding errors, which is why amounts should be floats
> A check on the total says nothing about the parts. A negative payment is really a withdrawal from the other account. Bitcoin's 2010 overflow bug was the same pattern: the total looked fine because two enormous outputs wrapped round to a negative sum. Check every amount is in range (positive, below a limit), then check the sum. Use integers (cents) or decimal types for money, not floats.
