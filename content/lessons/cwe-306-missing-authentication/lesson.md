# CWE-306
order: 21
name: Missing Authentication for Critical Function
short: Missing Authentication
category: Access Control

## Summary
A critical function (admin action, configuration change, data export, device control) can be invoked without proving identity at all.

## Impact
Anyone who can reach the endpoint can perform the action — frequently exploited in appliances and management interfaces.

## Prevention
- Require authentication on every non-public endpoint; deny by default via global middleware/filters.
- Don't rely on "nobody knows this URL" or network location alone.
- Re-authenticate for highly sensitive actions.

## Quiz
Q: An undocumented `/internal/reset-config` endpoint has no login. "Nobody knows the URL." Safe?
- [ ] Yes, obscurity is enough
- [x] No — URLs leak via JS bundles, logs, scanners and brute force
> Security through obscurity is not authentication.

Q: Best way to avoid forgetting authentication on a new endpoint?
- [x] Global authentication requirement with explicit opt-out for public routes
- [ ] Code review only
> Fail-closed defaults make the safe behavior automatic.
