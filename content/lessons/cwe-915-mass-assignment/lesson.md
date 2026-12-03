<!--
  Sources:
  https://cwe.mitre.org/data/definitions/915.html
  https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/
  https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html
  https://github.blog/2012-03-04-public-key-security-vulnerability-and-mitigation/
  https://gist.github.com/peternixey/1978249
  https://www.tenable.com/security/research/tra-2025-09
  https://github.com/advisories/GHSA-rp28-mvq3-wf8j
-->
# CWE-915
order: 27
name: Improperly Controlled Modification of Dynamically-Determined Object Attributes
short: Mass Assignment
category: Access Control

## Summary
Also called *mass assignment*, *autobinding* or *object injection*. To save typing, the code copies every field of the incoming request onto a model object (`setattr` in a loop, `Object.assign(user, req.body)`, binding the request straight to a database entity) and saves it. The developer was thinking about the fields the form shows, such as name and bio. The attacker sends the fields the *model* has: `role`, `is_admin`, `email_verified`, `owner_id`, `balance`. Nothing in the request is technically malformed, so validation passes. Walk-through: the profile page sends `{"display_name": "Ann"}` to `PATCH /api/me`. The attacker replays it as `{"display_name": "Ann", "role": "admin"}`, the handler copies both keys, and the next page load shows the admin menu. Attackers find these hidden fields by reading API responses (which often return the whole object), JavaScript bundles, API docs, or simply guessing common names. OWASP's API Security Top 10 (2023) groups this with over-exposed response fields as API3, *Broken Object Property Level Authorization*: the user may edit the object, but not every property of it.

## Impact
Privilege escalation to admin, taking over other accounts (overwriting `email`, `password_reset_token` or `user_id`), moving records between tenants, skipping payment or approval steps (`paid: true`, `status: "approved"`), and changing prices or balances. The best-known case is from March 2012: Egor Homakov added a hidden `user_id` field to GitHub's public-key form. The Rails controller assigned it without question, his SSH key was attached to the Rails organization's account, and he pushed a commit to the `rails/rails` master branch to make the point. The incident pushed Rails to move to *strong parameters* (an explicit allowlist) by default. The bug class is still common: in 2025 Tenable reported CVE-2025-2304 in Camaleon CMS, where the password-change action passed parameters through Rails' `permit!` (which allows *everything*), so a logged-in user could add a `role` field and become administrator.

## Prevention
- Allowlist, don't blocklist: name the exact fields each endpoint may change (`pick`, strong parameters, a schema with unknown fields rejected). A blocklist of "dangerous" fields misses the next column someone adds.
- Bind requests to a dedicated input type (DTO, request model, schema), never directly to the database entity. Different actions get different DTOs: a user's "edit profile" is not an admin's "edit user".
- Set sensitive fields only from trusted sources in server code: `owner_id` from the session, `role` from an admin-only endpoint, `price` from the catalog.
- Reject or log unexpected fields instead of silently ignoring them; it makes probing visible and catches client bugs early.
- Don't return whole objects in responses either. Responses that list `is_admin` or `role` tell attackers exactly which fields to try.
- Test it: for each write endpoint, add a test that sends an extra privileged field and asserts it was not stored.

## Quiz
Q: `PATCH /api/me` runs `user.update(request.json)` and the UI only sends `display_name` and `bio`. Why is this vulnerable?
- [ ] It isn't, because the UI never sends other fields
- [x] The attacker controls the request, not the UI, so they can add `role`, `email_verified` or any other column and the update will copy it
- [ ] Only if the request isn't sent over HTTPS
> The browser form is a suggestion. Anyone can replay the request with curl or a proxy and add keys. The server has to decide which fields are writable.

Q: Which fix is most robust?
- [ ] Delete `role` and `is_admin` from the body before saving
- [x] Bind the body to a DTO that contains only `display_name` and `bio`, then copy those two onto the user
- [ ] Hide the admin fields from the API documentation
> A blocklist must be updated every time the model grows (next month someone adds `credit_limit`). With an allowlist, a new column is not writable until someone decides it should be. Hiding fields from the docs is not access control.

Q: An app returns `{"id": 7, "name": "Ann", "plan": "free", "trial_ends": "2026-01-01"}` from `GET /api/me`. Why does that matter for mass assignment?
- [x] It tells the attacker the internal field names to try in a write request, such as `"plan": "enterprise"`
- [ ] It doesn't; reads and writes are unrelated
- [ ] It's only a problem if the response is cached
> Attackers commonly copy field names from responses into `PATCH`/`PUT` bodies. Returning only what the client needs (a response DTO) removes the hints and limits data exposure. OWASP files both problems under API3:2023.

Q: In the 2012 GitHub incident, what was the mass-assigned field?
- [ ] `password`
- [x] `user_id` on the public-key form, which attached the attacker's SSH key to another account
- [ ] `is_admin`
> The key was saved with an attacker-chosen owner. Ownership fields (`user_id`, `owner_id`, `tenant_id`) are as dangerous as role flags, and they should always come from the session, never the request.
