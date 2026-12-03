# CWE-416
order: 7
name: Use After Free
short: Use After Free
category: Memory Safety

## Summary
Memory is used after it has been freed. The allocator may have handed that memory to something else, so the stale pointer now reads or writes another object.

## Impact
Crashes and frequently arbitrary code execution — attackers groom the heap so the freed slot is refilled with data they control (e.g. a fake vtable).

## Prevention
- Use RAII and smart pointers (`std::unique_ptr`, `std::shared_ptr`) instead of manual `delete`/`free`.
- Keep a single clear owner for each allocation. Setting a pointer to `NULL` after freeing helps, but only for that one variable — any other copies of the pointer still dangle.
- Beware of iterators/references into containers that may reallocate.
- Test with AddressSanitizer and fuzzing; in managed code, watch out for disposed objects and native handles.

## Quiz
Q: Which C++ tool most directly prevents use-after-free from manual ownership mistakes?
- [x] std::unique_ptr / RAII ownership
- [ ] Using `int` instead of `size_t`
- [ ] Adding more comments
> RAII ties the lifetime of memory to an owner object, removing manual `delete` calls and the dangling pointers they leave.

Q: In a garbage-collected language, what's the closest equivalent bug?
- [ ] There is none at all
- [x] Using an object after it was disposed/closed (e.g. a closed stream or native handle)
> GC prevents raw use-after-free, but resources with explicit lifetimes (handles, buffers from pools, native memory) can still be used after release.
