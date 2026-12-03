# CWE-639
order: 24
name: Authorization Bypass Through User-Controlled Key
short: IDOR (User-Controlled Key)
category: Access Control

## Summary
Also known as IDOR (Insecure Direct Object Reference): the user supplies an ID (`/invoices/1043`) and the server returns that record without checking it belongs to them.

## Impact
Horizontal privilege escalation — reading or modifying other users' records simply by changing a number.

## Prevention
- Scope every query by the current user/tenant (`WHERE id = ? AND owner_id = ?`).
- Check ownership/permission on every object access, including updates and deletes.
- Random UUIDs make guessing harder but are *not* an access control.

## Quiz
Q: Switching invoice IDs from integers to UUIDs fixes IDOR?
- [ ] Yes
- [x] No — it only makes IDs harder to guess; IDs leak, so ownership must still be checked
> Unpredictable IDs are defense in depth, not authorization.

Q: Which query is safe?
- [ ] `SELECT * FROM invoices WHERE id = ?`
- [x] `SELECT * FROM invoices WHERE id = ? AND owner_id = ?`
> Binding the current user's ID into the query enforces ownership at the data layer.
