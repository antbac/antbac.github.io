# CWE-20
order: 18
name: Improper Input Validation
short: Improper Input Validation
category: Files & Data

## Summary
Input isn't checked for the properties the code relies on — type, range, length, format, or business rules (e.g. negative quantities).

## Impact
Varies widely: logic abuse (free products, negative transfers), crashes, and it's often the root cause enabling other weaknesses.

## Prevention
- Validate on the server, at trust boundaries, using allow-lists (what is *allowed*), not blocklists.
- Check type, range, length and format; parse into strong types early.
- Enforce business rules (quantity > 0, amount ≤ balance) server-side.
- Use schema validation libraries (pydantic, Joi/zod, Bean Validation, DataAnnotations).

## Quiz
Q: A shop computes `total = price * quantity`. What input breaks it?
- [x] A negative quantity, giving a negative total (credit)
- [ ] A very small price
> Business-logic constraints are part of validation: quantity must be a positive integer within limits.

Q: Client-side validation in JavaScript is...
- [ ] Sufficient on its own
- [x] Good for UX, but must be repeated on the server
> Attackers bypass the browser entirely. Server-side validation is the security control.
