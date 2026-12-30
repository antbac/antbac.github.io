<!--
  Sources for the incident in Impact (Coinbase Retail Advanced Trading API, February 2022):
  https://www.bankinfosecurity.com/market-nuking-coinbase-api-bug-halted-new-trading-orders-a-18582 (missing validation: source account not matched to the product; SHIB/BTC example; cancel-only mode)
  https://www.securityweek.com/coinbase-pays-250k-market-nuking-security-flaw/ ($250,000, largest Coinbase bounty; not maliciously exploited)
  https://www.theblock.co/news/ecosystems/2022-02-19-coinbase-rewards-researcher-250000-for-discovering-market-nuking-bug-134818 (Tree of Alpha)
  https://www.bloomberg.com/news/articles/2022-02-11/coinbase-halts-a-trading-feature-after-vulnerability-warning
  CWE entry:
  https://cwe.mitre.org/data/definitions/863.html
-->
# CWE-863
order: 17
name: Incorrect Authorization
short: Incorrect Authorization
category: Access Control

## Summary
Here the authorization check exists. It runs on every request, it has tests, it shows up in code review, and it's wrong. It asks the wrong question, asks the right question about the wrong thing, or believes whatever the client says. Think of a bouncer who checks that you're wearing a wristband but never looks at the colour, or one who asks "are you on the VIP list?" and nods when you say yes. That's what makes it sneakier than a missing check: everyone who reads the code sees a guard and moves on.

A walk-through: a Flask app stores the user's role in a cookie when they log in, and the admin route checks `if request.cookies.get("role") != "admin": abort(403)`. Mallory logs in as an ordinary customer, opens her browser's developer tools, edits the cookie to `role=admin` (or sends `Cookie: role=admin` with curl) and calls `POST /admin/promote` with her own user ID. The check runs, reads `admin`, and lets her in. The guard did its job perfectly. It just asked Mallory to vouch for herself.

The usual shapes: trusting something the client controls (a cookie, a hidden form field, an `isAdmin` flag in the JSON body, a JWT that was decoded but never verified); checking that a role *exists* rather than which role it is; checking *view* permission before allowing an *edit*; checking one object and then acting on another; and plain logic slips, like `||` where `&&` belongs or a string comparison that matches prefixes.

## Impact
Privilege escalation: customers become admins, readers become editors, one tenant reaches another tenant's data. These bugs survive longer than missing checks because the code *looks* protected, and the easy test (the right user can do the right thing) passes. Only the test nobody wrote (the wrong user tries it) fails.

A real incident: in February 2022, the researcher known as *Tree of Alpha* found that Coinbase's Retail Advanced Trading API checked the wrong thing before accepting a trade. An order named a product (say BTC-USD) and the account the money came from. The API confirmed that the source account had enough balance, but not that it held the coin being sold. So a user with 100 SHIB and zero bitcoin could edit the request to "sell 100 BTC" from their SHIB account, and the order went to the order book. Coinbase switched the platform to cancel-only mode, patched it, said it found no malicious use, and paid a $250,000 bounty, its largest to date. The check was there. It was guarding the wrong pocket.

## Prevention
- Decide from server-side facts only: the user record tied to the session, or claims from a token whose signature, issuer and audience you verified. Never from cookies, headers, hidden fields or JSON flags the client can edit.
- Check the specific permission for the specific action *and* the specific object: "may edit document 42", not "is logged in" or "may view documents".
- Check the exact value, not just its presence: `RequireRole("admin")`, not `RequireClaim("role")`; full string equality, not prefix matching.
- Authorize the object you actually act on. If you check account A and then move money from account B, you checked nothing.
- Keep the rules in one place (a policy class, `PermissionEvaluator`, an authorization service) so they can be read, reviewed and tested together.
- Write the negative tests: every role against every action, plus odd values such as an empty role, a different case, or someone else's ID.

## Quiz
Q: After login, the server sets a cookie `role=customer`, and the admin route checks that the cookie says `admin`. What's wrong?
- [ ] Nothing, as long as the cookie is set with `HttpOnly` and `Secure`
- [x] The client can change its own cookie to `role=admin`, so the check trusts the attacker's word
- [ ] Nothing, because cookies can only be changed by JavaScript on the same site
- [ ] The role should be in a hidden form field instead, which users can't see
> Cookies live on the user's machine, and the user can edit them in developer tools or send any value with curl. `HttpOnly` stops page scripts from reading the cookie and `Secure` keeps it off plain HTTP; neither stops the owner from changing it. A hidden form field is just as editable. Look the role up from the server-side session or a token whose signature you verify.

Q: An ASP.NET Core policy named `AdminOnly` is built with `RequireClaim("role")`. A customer whose token has `"role": "customer"` calls an admin endpoint. What happens?
- [ ] It's denied, because the policy is named `AdminOnly`
- [ ] It's denied, because `RequireClaim` compares the claim against the policy name
- [ ] It's allowed only if the customer's token is expired
- [x] It's allowed: `RequireClaim("role")` only checks that the claim exists, so any role passes
> A policy's name is a label for humans, and the framework doesn't read meaning into it. `RequireClaim` with one argument checks only that the claim is present; to check its value, write `RequireClaim("role", "admin")` or `RequireRole("admin")`. An expired token would be rejected by authentication before the policy runs. A test that calls the endpoint as each non-admin role would catch this in seconds.

Q: What's the difference between CWE-862 Missing Authorization and CWE-863 Incorrect Authorization?
- [ ] 862 is about logged-out users, 863 about logged-in users
- [ ] 862 applies to APIs, 863 applies to web pages
- [x] 862 means no permission check runs at all; 863 means a check runs but decides wrongly
- [ ] They are the same weakness under two names
> Both let the wrong person do the wrong thing, and both can hit logged-in or anonymous users, in APIs or web pages. The difference is what a reviewer finds: with 862 there's no check to read, with 863 there's a check that looks fine until you ask what it really compares. (Missing *authentication*, where the server never asks who you are at all, is CWE-306.)
