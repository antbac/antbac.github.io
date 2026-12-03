# CWE-787
order: 5
name: Out-of-bounds Write
short: Out-of-bounds Write
category: Memory Safety

## Summary
The program writes data past the end (or before the start) of a buffer. In memory-unsafe languages this silently corrupts neighbouring memory; memory-safe languages catch it at runtime.

## Impact
Corrupted data, crashes, and — very often — arbitrary code execution, because attackers can overwrite return addresses, function pointers or object metadata.

## Prevention
- Validate every index and length against the real buffer size before writing.
- Prefer containers and views that carry their size (`std::vector`, `std::array`, `std::string`, `std::span`) and use checked access such as `.at()` — plain `operator[]` is not bounds-checked, even on these types. Prefer memory-safe languages where you can.
- Compile with hardening: stack protector, `_FORTIFY_SOURCE`, ASan in testing, and fuzz your parsers.
- In managed languages, avoid `unsafe`/native code paths unless necessary — that's where this bug comes back.

## Quiz
Q: In Java, writing `arr[10]` on a 10-element array...
- [ ] Silently corrupts memory
- [x] Throws ArrayIndexOutOfBoundsException
- [ ] Is a compile error
> Managed runtimes check bounds. The bug becomes a crash (denial of service) instead of memory corruption — unless you use unsafe/native code.

Q: Why is an out-of-bounds write in C so dangerous?
- [ ] It always crashes immediately
- [x] It can overwrite control data like return addresses, enabling code execution
- [ ] It only affects performance
> Nothing stops the write, so attackers can shape adjacent memory to hijack control flow.
