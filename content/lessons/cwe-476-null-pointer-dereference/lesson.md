# CWE-476
order: 13
name: NULL Pointer Dereference
short: NULL Pointer Dereference
category: Memory Safety

## Summary
The program uses a pointer or reference that is null — often a lookup or allocation result that wasn't checked.

## Impact
Crashes (denial of service). In C/C++ kernels or with mapped low memory it can occasionally be escalated further.

## Prevention
- Check return values of allocations and lookups before use.
- Use types that express absence: `Optional`, nullable reference types (C#), `std::optional`, type checkers (mypy/TypeScript strict).
- Fail gracefully with a clear error instead of crashing the process.

## Quiz
Q: In C#, what feature helps catch null dereferences at compile time?
- [x] Nullable reference types (`#nullable enable`)
- [ ] The `dynamic` keyword
- [ ] `unsafe` blocks
> With nullable reference types, the compiler warns when you dereference something that might be null.

Q: Why is a NULL dereference a *security* issue in a web service?
- [x] An attacker who can trigger it repeatedly can crash the service (denial of service)
- [ ] It isn't
> Availability is part of security. Unhandled exceptions or segfaults from attacker input are DoS vectors.
