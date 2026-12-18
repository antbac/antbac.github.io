<!--
  Sources:
  https://cwe.mitre.org/data/definitions/122.html
  https://blog.qualys.com/vulnerabilities-threat-research/2021/01/26/cve-2021-3156-heap-based-buffer-overflow-in-sudo-baron-samedit
  https://www.qualys.com/2021/01/26/cve-2021-3156/baron-samedit-heap-based-overflow-sudo.txt
  https://www.sudo.ws/security/advisories/unescape_overflow/
-->
# CWE-122
order: 16
name: Heap-based Buffer Overflow
short: Heap-based Buffer Overflow
category: Memory Safety

## Summary
A block of memory from `malloc` or `new` gets written past its end. The heap is the program's long-term storage: objects that outlive a single function call sit there side by side like flats in a block, with the allocator's own bookkeeping (block sizes, free-list pointers) tucked in between as the walls. Overflow one block and you're not making a mess in your own flat any more; you're knocking through into the neighbours'.

The surprising part: the bug is rarely a missing bounds check on the copy. Usually the copy dutifully writes exactly what it was told to, and the *size* is wrong, because the arithmetic that chose it was wrong. It's booking a table for 4 because the reservation form only had one digit, then seating 14.

Walk-through: a file parser reads `count` from the header and allocates `count * 64` bytes. The attacker's file says `count = 0x0400000000000001`. On a 64-bit machine that multiplication wraps around to just `64`, so `malloc` cheerfully hands back a 64-byte block. The loop then copies `count` records into it, ploughing through megabytes of other objects. The other usual suspects are the off-by-one (`malloc(strlen(s))` with no room for the terminating `\0`) and units that don't match: characters versus bytes, elements versus bytes.

In Java, C#, Python, JavaScript and Go the runtime checks bounds, so the same wrong size gives you an exception instead of corruption. That safety net ends where you leave the runtime: `ctypes`, `Marshal`, JNI, cgo, `unsafe` or WebAssembly memory.

## Impact
Heap layouts are less predictable than the stack, but attackers have spent decades learning to arrange them ("heap grooming": allocating and freeing objects until the block they can overflow sits right next to the one they want to hit). Overwrite a neighbouring object's function pointer or length field, or the allocator's metadata, and a corrupted byte becomes arbitrary code execution. At minimum the process crashes, often much later and somewhere unrelated, which makes these bugs miserable to debug: the victim gets the blame and the culprit is long gone.

A famous example is *Baron Samedit* (CVE-2021-3156), disclosed by Qualys in January 2021. When `sudo` copied command-line arguments into a heap buffer, it treated a backslash as "the next character is escaped" and skipped ahead. An argument ending in a single backslash made it skip past the string's terminating `\0` and keep copying whatever came next, overflowing the buffer. Running `sudoedit -s` with such an argument reached that code. The result: any local user could become root, even users not listed in `sudoers` and without knowing any password. Qualys got root on default installs of Ubuntu 20.04, Debian 10 and Fedora 33. The bug had been in sudo since July 2011, nearly ten years, and was fixed in sudo 1.9.5p2. One stray backslash, a decade of root for everyone.

## Prevention
- Treat every size calculation that uses untrusted numbers as code that must be checked: reject absurd counts first, then let `calloc(count, size)`, `__builtin_mul_overflow`, `Math.multiplyExact` or `checked` arithmetic catch wrap-around.
- Size the buffer from the data you'll actually write (encoded bytes, plus one for the terminator), not from a different measurement of it.
- Prefer containers that carry their own size: `std::vector`, `std::string`, `Span<T>`. Use the framework helpers for native strings (`Marshal.StringToCoTaskMemUTF8`, `ctypes.create_string_buffer(data)`).
- When a parser skips characters (escapes, quotes, multibyte sequences), check that skipping never steps over the end of the input.
- Fuzz every parser of untrusted input with AddressSanitizer enabled. It reports the exact line of a one-byte heap overflow that would otherwise corrupt memory silently.

## Quiz
Q: A parser does `malloc(count * sizeof(struct item))`, with `count` read from an uploaded file, and checks that `malloc` didn't return NULL. What's the remaining problem?
- [ ] None: checking for NULL covers every allocation failure
- [x] `count * sizeof(struct item)` can wrap around to a small number, so `malloc` succeeds with a tiny block that the copy loop then overflows
- [ ] `malloc` should be `new`, which checks sizes automatically
- [ ] The buffer is on the heap, so overflowing it can't affect the return address and is harmless
> The NULL check only catches allocations that *fail*. A wrapped size succeeds, with the wrong size. `new item[count]` does check for overflow in modern C++, but any manual multiplication passed to it doesn't, so the problem just moves. And heap overflows don't need the return address: neighbouring objects and allocator metadata are enough to take control. Bound `count`, then use `calloc` or an overflow-checked multiply.

Q: `char *p = malloc(strlen(s)); strcpy(p, s);` What's wrong?
- [ ] Nothing: `strlen` returns exactly how many bytes `s` takes
- [ ] `strcpy` is deprecated, but this call is still within bounds
- [ ] The buffer is one byte too *big*, which wastes memory but is safe
- [x] `strlen` doesn't count the terminating `\0`, so `strcpy` writes one byte past the end of the block
> A string `"abc"` takes 4 bytes in memory: `a`, `b`, `c`, `\0`. `strlen` says 3, and `strcpy` writes 4. One byte sounds harmless, but it can land on the allocator's size field for the next block, and published exploits have turned a single byte into root. Allocate `strlen(s) + 1`, or use `strdup` or `std::string`.

Q: JavaScript glue code allocates `str.length` bytes in WebAssembly memory and writes the string's UTF-8 encoding into it. Which input overflows the allocation?
- [x] Any string with non-ASCII characters, such as `"héllo"`
- [ ] Only strings longer than 64 KB, one WebAssembly page
- [ ] None: JavaScript checks array bounds, so overflows are impossible
> `str.length` counts UTF-16 code units; UTF-8 needs up to 3 bytes for each. `"héllo"` is 5 units but 6 bytes, so the write spills into whatever the WASM allocator put next. JavaScript's bounds checks stop you leaving the WASM memory as a whole, not overflowing one allocation inside it. Size the allocation from `TextEncoder().encode(str).length`.

Q: A team's service crashes once a week inside `malloc` itself, in a function that has nothing to do with the parser that was just patched. What is the most likely explanation?
- [ ] A bug in the C library's `malloc`, since that's where the crash happens
- [ ] The server is running out of memory
- [x] Some earlier code overflowed a heap block and corrupted the allocator's bookkeeping, which `malloc` only trips over later
- [ ] Nothing to worry about, as long as the service restarts automatically
> Heap overflows rarely crash where they happen. They overwrite the allocator's size and free-list fields, and the crash comes later, when some unrelated `malloc` or `free` reads the damage. Running out of memory makes `malloc` return NULL, not crash inside it. "It restarts" also means an attacker gets another try, and heap corruption that crashes by accident can often be steered on purpose. Reproduce it under AddressSanitizer, which stops at the write that overflowed, not at the later victim.
