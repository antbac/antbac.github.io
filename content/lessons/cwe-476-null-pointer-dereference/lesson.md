<!--
  Sources:
  https://cwe.mitre.org/data/definitions/476.html
  https://lwn.net/Articles/347006/
  https://access.redhat.com/security/cve/cve-2009-2692
  https://ubuntu.com/security/CVE-2009-2692
  https://www.infoq.com/presentations/Null-References-The-Billion-Dollar-Mistake-Tony-Hoare/
  https://www.prisma.io/docs/orm/prisma-client/special-fields-and-types/null-and-undefined
-->
# CWE-476
order: 13
name: NULL Pointer Dereference
short: NULL Pointer Dereference
category: Memory Safety

## Summary
The code asks for something, gets back "nothing" (`NULL`, `null`, `None`, `undefined`), and uses it anyway. Plenty of everyday functions answer "not found" that way: a database lookup for an unknown ID, a missing query parameter, a missing environment variable, a failed allocation. The developer tested with data that exists, so the "nothing" case never came up. The attacker tests with data that doesn't. Walk-through: `GET /users/42/city` works fine. The attacker sends `GET /users/999999/city`. `findById` returns `null`, the next line reads `user.address.city`, and the handler crashes. In Java that's a `NullPointerException`, in Python an `AttributeError`, in C a segfault that takes down the whole process. Tony Hoare, who added the null reference to ALGOL W in 1965, later called it his "billion-dollar mistake". It's an empty envelope: harmless to hold, and a problem only when someone tries to read the letter inside.

## Impact
Mostly availability, and that alone matters. In managed languages one bad request usually costs one 500 error, but some setups crash the whole process: an unhandled promise rejection on modern Node, a crashed background worker, a message consumer that retries the same poisoned message forever. In C and C++ it's a segfault, so every request to the service fails until it restarts, and the attacker can keep it down by repeating the request. In operating-system kernels it has historically been worse: if a program can map memory at address zero, a kernel that follows a NULL pointer reads data, or even code, chosen by the attacker. That's what happened with CVE-2009-2692, found by Tavis Ormandy and Julien Tinnes in August 2009. The Linux socket code called a `sendpage` function pointer without checking it, and for some protocol families that pointer was NULL. A local user could map a page at address zero, put code there, and trigger the call to run it as root. It affected essentially every Linux 2.4 and 2.6 kernel released since 2001. The fix was a single NULL check. Linux's `vm.mmap_min_addr` setting, which stops programs from mapping memory at the bottom of the address space, exists to block this whole class of attack.

## Prevention
- Assume every lookup can come back empty, and decide what that means: a 404, a default value, or a clear error. Don't let it become a crash.
- Use types that say a value may be missing, so the compiler makes you deal with it: `Optional<T>` (Java), nullable reference types (C#), `T | None` with mypy, TypeScript's `strictNullChecks`, `std::optional` in C++.
- Check every C return value that can be NULL (`malloc`, `getenv`, `strchr`, `fopen`) before using it.
- Optional chaining (`user?.address?.city`) avoids the crash, but decide what an empty result should do. Don't let `undefined` quietly flow into the next query.
- Have a top-level error handler so one bad request fails that request, not the whole process.

## Quiz
Q: In C#, which feature flags possible null dereferences at compile time?
- [ ] The `dynamic` keyword
- [ ] Wrapping the code in `try { … } catch (NullReferenceException) { }`
- [x] Nullable reference types (`#nullable enable`)
- [ ] `unsafe` blocks
> With nullable reference types, `User?` and `User` are different types, and the compiler warns when you dereference a `User?` without checking it. `dynamic` turns off compile-time checking entirely. Catching `NullReferenceException` hides the bug instead of handling the "not found" case (and is widely considered bad practice). `unsafe` is for raw pointers and makes things less safe.

Q: Why is a NULL dereference a *security* issue in a web service?
- [ ] It isn't: the worst case is an error message in the log
- [ ] Because the null value is sent back in the response and leaks memory contents
- [ ] Only in C and C++, since managed languages handle nulls safely
- [x] An attacker who can trigger it on demand can crash requests or the whole service, over and over
> Availability is one of the three classic security goals, and an attacker controls *when* and *how often* this crash happens. In Java, C# or Python each attempt costs at least a 500 error and often noisy logs; in Node an unhandled rejection can kill the process, and in C it's a segfault. It doesn't leak memory contents (that's an out-of-bounds read, CWE-125).

Q: A Node service uses `const city = user?.address?.city;` and then runs `prisma.order.findMany({ where: { city } })`. What's the remaining risk?
- [x] The crash is gone, but an unknown user now produces `undefined`, which can silently turn into "match everything"
- [ ] None: optional chaining handles null safely
- [ ] It still throws a `TypeError` when `user` is `null`
> Optional chaining stops the exception, but doesn't decide what an empty result means. Prisma documents that `undefined` in a filter means "do nothing": the condition is left out of the query, so `where: { city: undefined }` matches every order. Other query builders differ, which is exactly why you shouldn't rely on it. It doesn't throw either: `?.` short-circuits to `undefined`. Handle the empty case explicitly, usually with a 404.
