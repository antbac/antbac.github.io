# CWE-284
order: 19
name: Improper Access Control
short: Improper Access Control
category: Access Control

## Summary
The umbrella weakness for failing to restrict who can access a resource. Typical examples: debug/admin interfaces exposed, files or resources with overly broad permissions, or access decided by something an attacker can control (like the source IP header).

## Impact
Unauthorized read/write access to data or functionality.

## Prevention
- Inventory every entry point (including debug, health, management endpoints) and protect or disable them in production.
- Never base access control on spoofable values like `X-Forwarded-For`, Referer, or hidden fields.
- Apply least privilege to files, processes and service accounts.
- Deny by default.

## Quiz
Q: An admin API is "restricted" to requests whose `X-Forwarded-For` header is 127.0.0.1. Safe?
- [ ] Yes
- [x] No — clients can set that header themselves
> Headers are attacker-controlled unless set by a trusted proxy that strips client values. Use real authentication.

Q: Which file permission is appropriate for a private key file?
- [x] Readable only by the owning service account (e.g. 0600)
- [ ] World-readable (0644)
> Least privilege applies to the filesystem too.
