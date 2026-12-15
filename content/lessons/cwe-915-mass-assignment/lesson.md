<!--
  Sources:
  https://cwe.mitre.org/data/definitions/915.html
  https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/
  https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html
  https://github.blog/2012-03-04-public-key-security-vulnerability-and-mitigation/
  https://gist.github.com/peternixey/1978249
  https://rubyonrails.org/2012/3/21/strong-parameters
  https://nvd.nist.gov/vuln/detail/CVE-2025-2304
  https://www.tenable.com/security/research/tra-2025-09
  https://github.com/advisories/GHSA-rp28-mvq3-wf8j
-->
# CWE-915
order: 27
name: Improperly Controlled Modification of Dynamically-Determined Object Attributes
short: Mass Assignment
category: Access Control

## Summary
Also called *mass assignment*, *autobinding* or *object injection*. To save typing, the code copies every field of the incoming request onto a model object and saves it: `setattr` in a loop, `Object.assign(user, req.body)`, or a framework binding the request straight to a database entity. It's a restaurant where you order from the menu, but the kitchen cooks whatever is written on the ticket. Most customers order soup. One writes "lobster, on the house".

The developer was thinking about the fields the form shows, such as name and bio. The attacker sends the fields the *model* has: `role`, `is_admin`, `email_verified`, `owner_id`, `balance`. Nothing in the request is malformed, so validation waves it through: `"admin"` is a perfectly valid value for `role`. The question nobody asked is whether *this user* may set it.

Walk-through: the profile page sends `{"display_name": "Ann"}` to `PATCH /api/me`. The attacker opens the browser's dev tools, replays the request as `{"display_name": "Ann", "role": "admin"}`, the handler copies both keys, and the next page load shows the admin menu. Finding field names takes no genius: API responses often return the whole object, and JavaScript bundles, API docs and plain guessing (`isAdmin`, `is_admin`, `admin`) cover the rest. OWASP's API Security Top 10 (2023) files this, together with responses that expose too many fields, as API3 *Broken Object Property Level Authorization*: the user may edit the object, just not every property of it.

## Impact
Anything stored in a column the user shouldn't touch is up for grabs: promote yourself to admin, skip email verification, set `paid: true` or `status: "approved"`, top up your own `balance`, or change `user_id` / `tenant_id` to move a record into someone else's account. The best-known case is from March 2012. Egor Homakov added a hidden `public_key[user_id]` field to GitHub's "add SSH key" form and set it to the ID of the Rails project. GitHub's Rails controller assigned it without question, so his key was saved as belonging to Rails, and he pushed a commit to the `rails/rails` repository to make his point. Within weeks the Rails team announced *strong parameters* (an explicit allowlist in the controller), which became the default in Rails 4. The bug is still around: in 2025 Tenable reported CVE-2025-2304 in Camaleon CMS (fixed in 2.9.1), where the password-change action passed parameters through Rails' `permit!`, a method that permits *everything*. A logged-in user could add a `role` field to the request and become an administrator. The allowlist feature existed; the code opted out of it.

## Prevention
- Allowlist, don't blocklist: name the exact fields each endpoint may change (`pick`, strong parameters, a schema with unknown fields rejected). A blocklist of "dangerous" fields misses the next column someone adds.
- Bind requests to a dedicated input type (DTO, request model, schema), never directly to the database entity. Different actions get different DTOs: a user's "edit profile" is not an admin's "edit user".
- Set sensitive fields only from trusted sources in server code: `owner_id` from the session, `role` from an admin-only endpoint, `price` from the catalog.
- Reject or log unexpected fields instead of silently ignoring them; it makes probing visible and catches client bugs early.
- Don't return whole objects in responses either. Responses that list `is_admin` or `role` tell attackers exactly which fields to try.
- Test it: for each write endpoint, add a test that sends an extra privileged field and asserts it was not stored.

## Quiz
Q: `PATCH /api/me` runs `user.update(request.json)`. The UI only sends `display_name` and `bio`, and the model validates every field's type and length. Is it safe?
- [ ] Yes: the UI never sends other fields
- [ ] Yes: validation rejects bad values, so `role` can't be set to anything invalid
- [x] No: the attacker writes the request, not the UI, and `"role": "admin"` is a perfectly *valid* value
> The form is a suggestion; anyone can replay the request with curl or a proxy and add keys. Validation answers "is this a legal value for the field?", not "may this user change this field?", and `admin` is a legal role. The server has to decide which fields are writable.

Q: Which fix is most robust?
- [x] Bind the body to a DTO that contains only `display_name` and `bio`, then copy those two onto the user
- [ ] Delete `role` and `is_admin` from the body before saving
- [ ] Hide the admin fields from the API documentation
- [ ] Make the `role` field read-only in the HTML form
> A blocklist has to be updated every time the model grows (next month someone adds `credit_limit` and forgets the list). With an allowlist, a new column isn't writable until someone decides it should be. Hiding fields from the docs or marking them read-only in the form only changes what honest users see; the attacker sends raw requests.

Q: An app returns `{"id": 7, "name": "Ann", "plan": "free", "trial_ends": "2026-01-01"}` from `GET /api/me`. Why does that matter for mass assignment?
- [ ] It doesn't: reads and writes go through different endpoints
- [x] It tells the attacker the internal field names to try in a write request, such as `"plan": "enterprise"`
- [ ] It's only a problem if the response is cached by a proxy
> Attackers copy field names from responses straight into `PATCH`/`PUT` bodies. Returning only what the client needs (a response DTO) removes the hints and limits data exposure. OWASP files both problems under API3:2023.

Q: `POST /api/projects` accepts `{"name": "Q3 plan", "owner_id": 42}`, and the client always fills `owner_id` with the logged-in user's ID. What should the server do?
- [ ] Trust it, because the client code sets it correctly
- [ ] Check that user 42 exists before saving
- [ ] Allowlist `owner_id` along with `name`, since the client needs to send it
- [x] Ignore or reject `owner_id` from the body and set the owner from the session
> Ownership fields (`user_id`, `owner_id`, `tenant_id`) are as dangerous as role flags: this is the exact field from the 2012 GitHub incident. Checking that user 42 exists only confirms the victim is real. Putting it on the allowlist makes the bug official. The server already knows who is logged in, so it should never ask.
