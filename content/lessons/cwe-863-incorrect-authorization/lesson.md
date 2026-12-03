# CWE-863
order: 17
name: Incorrect Authorization
short: Incorrect Authorization
category: Access Control

## Summary
An authorization check exists but is wrong: it checks the wrong thing, trusts client-supplied data (like a role in a cookie or request body), or uses flawed logic.

## Impact
Privilege escalation and unauthorized access, often harder to spot than a missing check because the code "looks" protected.

## Prevention
- Base decisions on server-side session/identity data, never on client-supplied roles or flags.
- Check permission for the specific action *and* resource.
- Use well-tested policy frameworks; keep rules simple and centralized.
- Test the negative paths: every role × every action.

## Quiz
Q: The request body includes `"isAdmin": true` and the server uses it to authorize. Problem?
- [x] Yes — the client controls it
- [ ] No, it's in the body not the URL
> Anything the client sends can be modified. Roles must come from the server-side session or token claims you verify.

Q: What's the difference between CWE-862 and CWE-863?
- [x] 862: no check at all; 863: a check exists but is wrong
- [ ] They're identical
> Both lead to the same outcome, but 863 is about flawed logic in an existing check.
