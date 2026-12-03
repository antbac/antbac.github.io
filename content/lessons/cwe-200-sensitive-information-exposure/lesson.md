# CWE-200
order: 20
name: Exposure of Sensitive Information to an Unauthorized Actor
short: Sensitive Information Exposure
category: Info & Resources

## Summary
The application reveals information that should be private: stack traces, internal paths, secrets, other users' data, or more fields than the client needs.

## Impact
Leaks help attackers plan further attacks or directly expose personal data, credentials and tokens.

## Prevention
- Return generic error messages to clients; log details server-side.
- Use explicit response DTOs/serializers that whitelist fields — never serialize whole database entities.
- Disable debug mode and verbose errors in production.
- Don't log secrets or tokens.

## Quiz
Q: An API returns the full `User` object including `passwordHash`. Fix?
- [x] Map to a response DTO containing only the fields the client needs
- [ ] Hide the field in the frontend
> If it's in the response, the attacker has it. Choose fields explicitly on the server.

Q: Showing a stack trace on a 500 error page is...
- [ ] Helpful and harmless
- [x] An information leak — reveals framework versions, paths and code structure
> Show a generic message plus a correlation ID; keep details in logs.
