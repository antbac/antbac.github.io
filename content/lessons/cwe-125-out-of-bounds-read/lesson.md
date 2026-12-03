# CWE-125
order: 8
name: Out-of-bounds Read
short: Out-of-bounds Read
category: Memory Safety

## Summary
The program reads past the boundaries of a buffer, typically because a length or index comes from untrusted input and isn't validated.

## Impact
Leaking secrets from adjacent memory (Heartbleed is the classic example), bypassing ASLR, or crashing.

## Prevention
- Never trust lengths from the network or files — check them against the actual data size.
- Use bounds-checked accessors and slices/spans that carry their length.
- Avoid sending out buffers from APIs that return uninitialized memory (e.g. `Buffer.allocUnsafe`) — strictly a related bug (CWE-908, use of uninitialized resource), but it leaks old memory the same way.
- Fuzz parsers and run tests under AddressSanitizer.

## Quiz
Q: A packet says "my payload is 64 KB" but only 1 byte arrives. The server echoes back 64 KB. What happened?
- [x] An out-of-bounds read leaked adjacent memory
- [ ] A buffer overflow wrote past the buffer
- [ ] Nothing — this is fine
> That's Heartbleed: the attacker-supplied length was trusted, so the server read and returned memory beyond the real payload.

Q: Which check prevents it?
- [ ] Check the claimed length is positive
- [x] Check the claimed length is ≤ the number of bytes actually received
> The claimed length must be validated against the real buffer size.
