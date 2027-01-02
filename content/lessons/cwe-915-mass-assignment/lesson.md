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
  https://github.com/owen2345/camaleon-cms/blob/2.9.0/app/controllers/camaleon_cms/admin/users_controller.rb (updated_ajax: params.require(:password).permit!; the user's field is called role; 2.9.1 permits only the two password fields)
-->
# CWE-915
order: 27
name: Improperly Controlled Modification of Dynamically-Determined Object Attributes
short: Mass Assignment
category: Access Control

## Summary
A restaurant lets customers fill in their own order ticket, and the kitchen cooks whatever the ticket says. Most people write "soup". One writes "lobster, on the house". The kitchen has no reason to object: lobster is a real dish, and the ticket is filled in very neatly.

*Mass assignment* (also called *autobinding*) is that kitchen in code. To save typing, the developer copies every field of the incoming request onto an object and saves it: `setattr` in a loop, `Object.assign(user, req.body)`, or a framework that binds the request straight to a database entity.

The developer was thinking of the fields the *form* shows, such as name and bio. The attacker thinks of the fields the *object* has: `role`, `is_admin`, `email_verified`, `owner_id`, `balance`. Validation waves them through, because `"admin"` is a perfectly valid value for `role`. The question nobody asked is whether *this user* may set it.

Walk-through: the profile page sends `{"display_name": "Ann"}` to `PATCH /api/me`. Ann opens the browser's dev tools and sends the request again, as `{"display_name": "Ann", "role": "admin"}`. The handler copies both fields, and the next time the page loads, there is an admin menu.

How did she know the field was called `role`? Often the API tells you: many responses return the whole object, internal fields included. JavaScript bundles and API docs help too, and otherwise there is plain guessing (`isAdmin`, `is_admin`, `admin`).

OWASP's API Security Top 10 (2023) lists this as API3, *Broken Object Property Level Authorization*, together with responses that reveal too many fields. In plain words: the user may edit the object, just not *every part* of it.

## Impact
Everything stored on the object is up for grabs. An attacker can promote themselves to admin, skip email verification, set `paid: true`, or top up their own `balance`. By changing `user_id` or `tenant_id`, they can move a record into someone else's account.

The best-known victim is GitHub. In March 2012, Egor Homakov added a hidden field, `public_key[user_id]`, to GitHub's form for updating an SSH key, and filled in the user ID of an account with access to the Rails project. GitHub, itself built with Ruby on Rails, assigned the field without question, so his key was saved as if it belonged to that account. He then pushed a commit to the `rails/rails` repository to make his point. It worked: within weeks the Rails team announced *strong parameters*, which make the developer list the fields a request may set, and they became the default in Rails 4.

A safety feature only helps if it stays on, though. In 2025, Tenable reported CVE-2025-2304 in Camaleon CMS, which runs on Rails. Its password-change action used `permit!`, the method that tells strong parameters to allow *everything*. Any logged-in user could add a `role` field while changing their password, and come out as an administrator (fixed in 2.9.1).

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
- [ ] No, but it would be if the endpoint required a login
> The form is a suggestion; anyone can replay the request with curl or a proxy and add keys. Validation answers "is this a legal value for the field?", not "may this user change this field?", and `admin` is a legal role. Requiring a login doesn't help, because the attacker has an account: it's their own profile they are editing. The server has to decide which fields are writable.

Q: Which fix is most robust?
- [x] Bind the body to a DTO that contains only `display_name` and `bio`, then copy those two onto the user
- [ ] Delete `role` and `is_admin` from the body before saving
- [ ] Hide the admin fields from the API documentation
- [ ] Make the `role` field read-only in the HTML form
> A blocklist has to be updated every time the model grows (next month someone adds `credit_limit` and forgets the list). With an allowlist, a new column isn't writable until someone decides it should be. Hiding fields from the docs or marking them read-only in the form only changes what honest users see; the attacker sends raw requests.

Q: An app returns `{"id": 7, "name": "Ann", "plan": "free", "trial_ends": "2026-01-01"}` from `GET /api/me`. Why does that matter for mass assignment?
- [ ] It doesn't: reads and writes go through different endpoints
- [ ] It's only a problem if the response is cached by a proxy
- [x] It tells the attacker the internal field names to try in a write request, such as `"plan": "enterprise"`
- [ ] It doesn't, as long as the IDs are random instead of sequential
> Attackers copy field names from responses straight into `PATCH`/`PUT` bodies. Returning only what the client needs (a response DTO) removes the hints and limits data exposure. Random IDs make it harder to find *other* people's objects, but here the attacker edits their own. OWASP files both problems under API3:2023.

Q: `POST /api/projects` accepts `{"name": "Q3 plan", "owner_id": 42}`, and the client always fills `owner_id` with the logged-in user's ID. What should the server do?
- [ ] Trust it, because the client code sets it correctly
- [ ] Check that user 42 exists before saving
- [ ] Allowlist `owner_id` along with `name`, since the client needs to send it
- [x] Ignore or reject `owner_id` from the body and set the owner from the session
> Ownership fields (`user_id`, `owner_id`, `tenant_id`) are as dangerous as role flags: the 2012 GitHub incident came down to a single `user_id`. Checking that user 42 exists only confirms the victim is real. Putting it on the allowlist makes the bug official. The server already knows who is logged in, so it should never ask.
