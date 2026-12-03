# CWE-122
order: 16
name: Heap-based Buffer Overflow
short: Heap-based Buffer Overflow
category: Memory Safety

## Summary
A buffer allocated on the heap (`malloc`/`new`) is overflowed, frequently because the allocation size was computed wrongly (integer overflow, off-by-one, missing terminator).

## Impact
Heap metadata or neighbouring objects are corrupted, often leading to code execution.

## Prevention
- Compute sizes with overflow checks (`calloc`, `__builtin_mul_overflow`, or size limits).
- Remember the `+1` for string terminators — or use `std::string`/`std::vector`.
- Validate lengths before copying into allocated buffers.
- Fuzz and test with AddressSanitizer.

## Quiz
Q: `malloc(count * sizeof(item))` — what can go wrong if `count` is attacker-controlled?
- [x] The multiplication overflows, allocating a tiny buffer that's then overflowed
- [ ] Nothing, malloc checks it
> Integer overflow in size calculations is a classic root cause of heap overflows. Use `calloc` or check before multiplying.

Q: `char *p = malloc(strlen(s)); strcpy(p, s);` — what's wrong?
- [x] No room for the NUL terminator: one-byte heap overflow
- [ ] Nothing
> `strlen` doesn't count the terminator. Off-by-one heap overflows are exploitable.
