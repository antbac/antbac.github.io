<!--
  Sources for the incident in Impact (Peloton API, 2021):
  https://techcrunch.com/2021/05/05/peloton-bug-account-data-leak/ (Jan Masters, Pen Test Partners; private profiles; partial fix left data open to any Peloton user)
  https://www.pentestpartners.com/security-blog/tour-de-peloton-exposed-user-data/ (timeline: reported Jan 2021; 2 Feb 2021 "partly resolved", data available to all authenticated users)
  https://www.securitymagazine.com/articles/95146-pelotons-api-exposes-riders-private-data
  https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/
  https://www.bankinfosecurity.com/peloton-api-flaws-exposed-users-data-prior-to-recent-patch-a-16534
  CWE entry:
  https://cwe.mitre.org/data/definitions/862.html
-->
# CWE-862
order: 4
name: Missing Authorization
short: Missing Authorization
category: Access Control

## Summary
The server does something (deletes a user, exports the customer list, refunds an order) without asking the one question that matters: *is this particular person allowed to do this?* It usually does check that *someone* is logged in. That's authentication: the bouncer looked at your ID at the door. Authorization is the bouncer also noticing you're now behind the bar pouring yourself drinks. Missing authorization is a club with a very thorough door and no staff inside.

A walk-through: the admin page has a red *Delete user* button, and the front end only shows it to admins. Mallory is a regular user. She opens her browser's developer tools, reads the app's JavaScript, and finds the request the button would send: `DELETE /api/users/17`. She sends it herself, with her own perfectly valid session cookie. The server checks "logged in?" (yes), skips "admin?" (nobody wrote that line), and user 17 is gone. Mallory never saw the button. She didn't need to.

The same bug hides in many outfits: an "unlisted" URL like `/admin/export.csv`, a mobile API that trusts the app to only call what its screens show, a GraphQL mutation nobody remembered to guard, or a list endpoint that returns every record and lets the front end filter out the ones you "shouldn't" see. In each case the check lives in the user interface, and the user interface belongs to the attacker.

## Impact
Regular users reach admin functions: deleting or editing accounts, changing roles (including their own), issuing refunds, reading reports and exports. Sometimes no login is needed at all. The OWASP API Security Top 10 lists it as *Broken Function Level Authorization* (API5:2023). It needs no clever payload, just a request nobody thought to refuse.

A real incident: in January 2021, Jan Masters of Pen Test Partners reported that **Peloton's** API would hand out riders' account data, such as age, gender, city, weight and workout statistics, even for profiles set to private, and without logging in at all. Peloton acknowledged the report, and its first fix, about two weeks later, put the API behind a login. That fixed authentication and left authorization exactly where it was: any Peloton customer could still request any other rider's private data. The hole was only closed properly in May 2021, after TechCrunch asked Peloton about it. A login wall tells you *who* is asking, not *what they may see*.

## Prevention
- Check authorization on the server for every request that reads or changes something. Hiding a button, a menu item or a URL is decoration, not security.
- Deny by default: make every route require a role or policy unless it is explicitly marked public, so a forgotten annotation fails closed (403) instead of open.
- Put checks in one shared place (middleware, `@PreAuthorize`, `[Authorize(Policy = ...)]`, a decorator) so each route states its rule in one line that reviewers can see.
- Don't send data to the client and let the front end decide what to show; filter on the server.
- Test as the wrong person: call every privileged endpoint with a regular user's session and with no session at all, and expect 403 or 401. Automate it so new routes are covered too.

## Quiz
Q: The *Delete user* button only appears for admins. A regular user sends `DELETE /api/users/17` with their own session cookie. What happens?
- [ ] It fails, because the request didn't come from the admin page
- [x] It succeeds, unless the server itself checks the caller's role
- [ ] It fails, because the session cookie belongs to a non-admin and browsers block that
- [ ] It fails, because the API URL isn't shown anywhere in the regular user's interface
> The server can't tell which page a request came from (the `Referer` header is easy to fake), and browsers don't know or care about your app's roles: they just attach the cookie. "Hidden" URLs aren't hidden either: they're in the JavaScript every user downloads. Only a role check on the server stops this request.

Q: A Flask route has `@login_required`, an ASP.NET controller has a bare `[Authorize]`. Is the delete endpoint behind them protected against regular users?
- [ ] Yes, both attributes block anyone who isn't an administrator
- [ ] Yes, as long as the request also carries a valid CSRF token
- [ ] Only if the endpoint is left out of the public API documentation
- [x] No, both only require *some* signed-in user; you still need a role or policy check such as `[Authorize(Roles = "Admin")]`
> These attributes answer "who are you?", not "may you do this?". A CSRF token proves the request came from your own site's form, not that the user may delete accounts: Mallory gets a valid token for her own session. And leaving a route out of the docs doesn't stop anyone who reads the front-end code or guesses `DELETE` on a URL they already know.

Q: A teammate adds a new admin endpoint and forgets the role check. Which setup catches that mistake before it ships?
- [x] Deny by default: every route needs an explicit policy or a "public" marker, and tests call each route as a regular user
- [ ] Give admin endpoints unguessable names like `/api/x9f3k2/purge`
- [ ] A web application firewall in front of the API
- [ ] A code-review checklist item saying "remember the role check"
> With deny by default, the forgotten check fails closed: the route returns 403 for everyone until someone writes the rule. Secret URLs end up in JavaScript bundles, logs and browser history. A firewall sees a perfectly normal request from a logged-in user, so there's nothing for it to block. A checklist helps, but it depends on the same human memory that forgot the check in the first place.
