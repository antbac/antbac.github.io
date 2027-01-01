<!--
  Sources:
  https://cwe.mitre.org/data/definitions/122.html
  https://blog.qualys.com/vulnerabilities-threat-research/2021/01/26/cve-2021-3156-heap-based-buffer-overflow-in-sudo-baron-samedit
  https://www.qualys.com/2021/01/26/cve-2021-3156/baron-samedit-heap-based-overflow-sudo.txt
  https://www.sudo.ws/security/advisories/unescape_overflow/
  Checked with gcc 13.3 and glibc on x86-64 Linux: two malloc(24) blocks are 32 bytes apart; strcpy of 32 'A's plus "admin" into the first makes the second read "admin", and free() on the second then aborts with "double free or corruption". malloc(5) has 24 usable bytes, so the one-byte overflow goes unnoticed there, while AddressSanitizer reports it ("WRITE of size 6").
-->
# CWE-122
order: 16
name: Heap-based Buffer Overflow
short: Heap-based Buffer Overflow
category: Memory Safety

## Summary
The program asks for a block of memory with `malloc` or `new`, then writes more into it than it asked for.

The *heap* is where a program keeps things that must outlive a single function call. Think of a long row of self-storage units. Your data is in one, somebody else's is next door, and between them hangs a small tag where the landlord (the *allocator*) notes how big each unit is. Stuff too much into yours and it bursts through the wall, squashing the tag and then the neighbour's belongings.

Walk-through: a C program stores a nickname in one 24-byte block and the user's role in another. On a typical 64-bit Linux machine, the second block can start just 32 bytes after the first. The code copies the nickname without checking its length. The attacker picks 32 letters followed by `admin`. The letters fill the nickname's block and flatten the tag, and `admin` lands exactly where the role used to say `guest`. Congratulations on the promotion. Much later the program frees the role, the allocator reads the flattened tag, and the program crashes, in code that did nothing wrong.

Often the copy itself is fine and the *size* is wrong. A file says it holds `0x0400000000000001` records of 64 bytes. Multiply those and the result doesn't fit in 64 bits, so it wraps around like an old odometer and comes out as `64`. `malloc` happily hands over room for one record, and the loop starts writing as many as the file contains. The other usual suspects: forgetting the byte for a string's terminating `\0`, and measuring in one unit but writing in another (characters versus bytes).

In Java, C#, Python, JavaScript and Go, the runtime checks bounds, so a wrong size normally gives you an exception. That protection ends where you step outside: `ctypes`, `Marshal`, JNI, cgo, `unsafe` code or WebAssembly memory.

## Impact
Whatever sits next door is up for grabs. Overwrite a flag or a role, and the attacker gains rights. Overwrite a function pointer, and they choose what code runs next. Who lives next door is less predictable than on the stack, so attackers arrange it: they make the program allocate and free objects until the right victim has moved in beside them ("heap grooming").

If nobody is steering, the program crashes, often much later and somewhere unrelated. The victim gets the blame, and the culprit is long gone.

A real incident: **Baron Samedit** (CVE-2021-3156), a bug in `sudo` found by Qualys and published in January 2021. `sudo` copied its command-line arguments into a heap buffer, and while copying it removed backslashes: on seeing one, it skipped it and copied the next character. So what if an argument *ends* with a backslash? Then the "next character" is the `\0` that marks the end of the string. `sudo` copied that, stepped over the finish line and kept running, writing whatever came next in memory into a buffer that had no room for it.

Running `sudoedit -s` with such an argument was enough to trigger it. Any local user could become root, without a password and without being listed in `sudoers`. Qualys proved it on Ubuntu 20.04, Debian 10 and Fedora 33. The bug had been there since July 2011 and was fixed in sudo 1.9.5p2. The program whose whole job is deciding who gets to be root had been saying "everyone" for almost ten years, to anyone who ended a sentence with `\`.

## Prevention
- Reject absurd counts and sizes from input first, then do the arithmetic with something that notices wrap-around: `calloc(count, size)`, `__builtin_mul_overflow`, `Math.multiplyExact`, or `checked` in C#.
- Measure what you will actually write: the encoded bytes, plus one for the terminator. Not the number of characters, and not "about that much".
- Prefer containers that carry their own size: `std::vector`, `std::string`, `Span<T>`.
- For strings passed to native code, use the helper that sizes the block for you: `Marshal.StringToCoTaskMemUTF8` in C#, `ctypes.create_string_buffer(data)` in Python.
- When a parser skips characters (escapes, quotes), check that there is a next character before you skip to it.
- Run tests and fuzzers with AddressSanitizer. It stops at the exact line that wrote one byte too many, instead of leaving you with a mystery crash next Thursday.

## Quiz
Q: A parser does `malloc(count * sizeof(struct item))`, with `count` read from an uploaded file, and checks that `malloc` didn't return NULL. What's the remaining problem?
- [ ] None: checking for NULL covers every allocation failure
- [x] The multiplication can wrap around to a small number, so `malloc` succeeds with a block that's far too small
- [ ] The code should use `new`, which checks sizes automatically
- [ ] None that matters: on the heap there's no return address to overwrite
> The NULL check only catches allocations that *fail*. This one succeeds, with the wrong size. In modern C++, `new item[count]` does check its own multiplication, but not one you did by hand beforehand, as in `new char[count * 64]`. And an attacker doesn't need a return address: neighbouring objects and the allocator's own notes will do. Put a limit on `count`, then use `calloc` or an overflow-checked multiplication.

Q: `char *p = malloc(strlen(s)); strcpy(p, s);` passes all tests. What's wrong with it?
- [ ] Nothing: `strlen` returns exactly how many bytes `s` takes up
- [ ] Nothing that matters: `malloc` always rounds up, so there's a spare byte
- [ ] `strcpy` may stop too early and leave out the `\0`
- [x] `strlen` doesn't count the terminating `\0`, so `strcpy` writes one byte past the block
> `"abc"` takes 4 bytes: `a`, `b`, `c`, `\0`. `strlen` says 3, and `strcpy` writes 4. Allocators do round up *some* sizes, which is why the tests pass: on 64-bit Linux, `malloc(5)` really gives you 24 bytes. But `malloc(24)` gives you 24 as well, so a 24-character string damages the allocator's notes, and attackers get to pick the length. A single stray byte has been enough for real exploits. Allocate `strlen(s) + 1`, or use `strdup` or `std::string`.

Q: JavaScript code allocates `str.length` bytes in WebAssembly memory and writes the string's UTF-8 encoding there. Which input writes more bytes than were allocated?
- [x] Any string with non-ASCII characters, such as `"héllo"`
- [ ] Only strings longer than 64 KB, one WebAssembly page
- [ ] None: JavaScript checks array bounds, so overflows are impossible
- [ ] None: `str.length` already counts bytes
> `str.length` counts UTF-16 units, not bytes, and UTF-8 needs up to 3 bytes for each. `"héllo"` has length 5 but takes 6 bytes, so the last one lands outside the allocation. JavaScript only stops you from leaving WebAssembly memory *as a whole*. Inside it, all the blocks look like one big array. Encode first, then allocate the length of the encoded bytes.

Q: A service crashes once a week inside `malloc`, in a function that hasn't changed in years. What is the most likely explanation?
- [ ] A bug in the C library's `malloc`, since that's where it crashes
- [ ] The server is running out of memory
- [x] Some earlier code overflowed a heap block and damaged the allocator's notes, and `malloc` only trips over it later
- [ ] A passing hardware glitch, since restarting the service makes it go away
> Heap overflows rarely crash where they happen. They damage the allocator's size fields and lists, and some innocent `malloc` or `free` pays for it later. Running out of memory normally makes `malloc` return NULL or gets the process killed, rather than crashing inside it. A restart "helps" only because it starts with an undamaged heap, until the same input comes along again. Reproduce it under AddressSanitizer, which stops at the write that did the damage, not at the victim.
