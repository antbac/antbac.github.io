# CWE-862
order: 4
name: Missing Authorization
short: Missing Authorization
category: Access Control

## Summary
The application performs an action or returns data without checking whether the current user is allowed to. Often the check exists in the UI (a hidden button) but not on the server.

## Impact
Regular users reach admin functions, or anyone reads and modifies data that belongs to someone else.

## Prevention
- Enforce authorization on the server for every endpoint — hidden UI is not security.
- Deny by default: make routes require a role/policy unless explicitly marked public.
- Centralize checks (middleware, attributes/annotations, policies) so they can't be forgotten.
- Write tests that call privileged endpoints as low-privilege users.

## Quiz
Q: The "Delete user" button only shows for admins. Is the endpoint protected?
- [ ] Yes, regular users can't see the button
- [x] No — anyone can send the HTTP request directly
> Attackers talk to your API directly, not through your UI. Each request must be authorized on the server.

Q: What's the safest default for a new route?
- [x] Require authorization unless explicitly marked public
- [ ] Public unless explicitly protected
> Deny-by-default means a forgotten annotation fails closed instead of exposing the endpoint.
