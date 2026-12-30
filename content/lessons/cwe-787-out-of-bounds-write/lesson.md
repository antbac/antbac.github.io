<!--
  Sources for the incident in Impact (CVE-2023-4863, libwebp):
  https://nvd.nist.gov/vuln/detail/CVE-2023-4863
  https://bugzilla.redhat.com/show_bug.cgi?id=2238431 (ReadHuffmanCodes() allocates too small a buffer; fixed in libwebp 1.3.2)
  https://www.securityweek.com/google-patches-chrome-zero-day-reported-by-apple-spyware-hunters/ (reported 2023-09-06 by Apple SEAR and Citizen Lab)
  https://www.helpnetsecurity.com/2023/09/12/cve-2023-4863/ ("Google is aware that an exploit for CVE-2023-4863 exists in the wild"; Firefox also fixed)
  Sources for the off-by-one NUL quiz question (CVE-2014-5119, glibc __gconv_translit_find):
  https://projectzero.google/2014/08/the-poisoned-nul-byte-2014-edition.html
  https://nvd.nist.gov/vuln/detail/CVE-2014-5119
  https://seclists.org/oss-sec/2014/q3/448
  CWE entry:
  https://cwe.mitre.org/data/definitions/787.html
-->
# CWE-787
order: 5
name: Out-of-bounds Write
short: Out-of-bounds Write
category: Memory Safety

## Summary
The program writes data past the end (or before the start) of a buffer. Picture a row of 16 numbered mailboxes. The postman is told "put this letter in box 20", and instead of saying "there is no box 20" he walks four boxes further down the wall and stuffs it into whatever is there: your neighbour's mailbox, the building's fuse box, the lock on the front door. C and C++ are that postman. `slots[20] = value` on a 16-element array compiles, runs, and writes 4 bytes into whatever memory happens to sit after the array.

A walk-through: a game server keeps `uint32_t slots[16]` and accepts a "set slot" message with two numbers, an index and a value. The attacker sends index `20` and value `0x41414141`. Nothing checks the index, so the server writes `0x41414141` 16 bytes past the end of `slots`. If the attacker gets to pick both numbers freely, that's a *write-what-where*: any value, at any offset they like. With a little homework about what sits nearby (a function pointer, a length field, the "is admin" flag of the next object), one message turns into control over the program.

Most out-of-bounds writes are less obvious than a missing index check. The usual suspects: a length taken from the input and trusted (`memcpy(buf, data, len)`), a size calculation that overflows and allocates too little (`count * size` wrapping around to a small number), an off-by-one (`<=` instead of `<`, or forgetting room for the terminating `\0`), and a negative index that walks *backwards* before the buffer. In Java, C#, Python, JavaScript and Go the runtime checks every array index and throws an exception (or panics) instead, so the bug becomes a crash, not corruption. It comes back in `unsafe` code, raw off-heap memory and native libraries, which is exactly where people go when they want speed. "I removed the bounds check to save a nanosecond" has paid for a lot of security researchers' holidays.

## Impact
A write in the wrong place corrupts data, crashes the program, and very often hands over code execution, because the bytes next to your buffer tend to be the ones that decide what runs next: return addresses on the stack, function pointers and virtual method tables in objects, and the allocator's own bookkeeping on the heap. Parsers for images, fonts, video and network protocols are the classic hiding place, since they read sizes from a file and then write that many bytes.

A real incident: **CVE-2023-4863**, a heap buffer overflow in libwebp, the library that decodes WebP images. A crafted lossless WebP file could make its `ReadHuffmanCodes()` function allocate a table that was too small and then write past the end of it while decoding. Apple's security team and the Citizen Lab reported it on September 6, 2023, and Google patched Chrome days later, saying it was aware that an exploit already existed in the wild. Because libwebp is built into so many browsers and apps, Firefox and many others had to ship fixes too, and the patched library itself is version 1.3.2. The damage needed nothing from the victim except an image being displayed: no click, no download dialog, just a picture.

## Prevention
- Check every index and length against the real size of the destination before writing: `index < count`, and `offset <= size - len` (written that way round so the check itself can't overflow).
- Use unsigned types (`size_t`) for sizes and indexes, so a "negative" index can't slip past an `index < count` check.
- Guard size arithmetic: before `malloc(count * size)`, check that the multiplication can't overflow, or use `calloc`, which does that check for you.
- In C++, prefer containers that know their size (`std::vector`, `std::array`, `std::string`, `std::span`) and use checked access such as `.at()` when the index comes from outside. Plain `operator[]` is not bounds-checked, even on these types.
- Use the bounded string functions correctly (`snprintf`, not `sprintf`) and leave room for the terminating `\0`.
- Compile with hardening (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2` or higher), and run tests and fuzzers with AddressSanitizer. Fuzz every parser that reads sizes from its input.
- In managed languages, stay away from C#'s `unsafe` blocks, Go's `unsafe` package, `sun.misc.Unsafe` and hand-written native code unless a profiler says you really need them. Where you do, validate offsets yourself; nothing else will.

## Quiz
Q: A C function handles `memcpy(buf, packet->data, packet->len)` where `buf` is `char buf[256]`. The code was reviewed and "only ever receives small packets". What's the problem?
- [ ] None, as long as the packets really are small in production
- [ ] `memcpy` stops at the first `\0`, so binary data is safe
- [x] `packet->len` comes from the sender, so anyone can send 5000 and have it copy 5000 bytes into a 256-byte buffer
- [ ] It's only a problem if `buf` lives on the stack; on the heap the extra bytes are harmless
> "Normal clients send small packets" says nothing about what an attacker sends, and the length field is part of the attacker's message. `memcpy` copies exactly `len` bytes and doesn't care about `\0` (that's `strcpy`). Heap overflows are just as exploitable as stack overflows: they overwrite neighbouring objects and allocator metadata instead of return addresses. Check `packet->len <= sizeof(buf)` before copying.

Q: In Java, `arr[10] = x;` runs on a 10-element array. What happens?
- [ ] It silently overwrites whatever sits after the array, just like in C
- [x] It throws `ArrayIndexOutOfBoundsException`: the bug becomes a crash instead of memory corruption
- [ ] It's a compile-time error, so it can never reach production
- [ ] The JVM grows the array to 11 elements
> The JVM checks every array access, so the write never happens. That still matters: an uncaught exception per request can be a denial of service. It isn't a compile error, because the compiler usually can't know the index in advance, and Java arrays never grow on their own. The C-style corruption comes back only with `sun.misc.Unsafe`, JNI or other native code.

Q: The code checks `if (offset + len > size) return -1;` before writing `len` bytes at `offset`. Both are 32-bit unsigned values from the input. How can an attacker still write out of bounds?
- [x] With `offset = 16` and `len = 0xFFFFFFF8`, the sum wraps around to `8`, which passes the check
- [ ] By sending a negative `offset`, since unsigned values can still be negative
- [ ] They can't: unsigned arithmetic makes this check airtight
- [ ] Only by also overflowing `size`, which the attacker doesn't control
> Unsigned values never go negative; they wrap around instead, so 16 plus 4294967288 becomes 8, and the check happily says yes before a gigantic copy. That's exactly why the check is safer written as `offset > size || len > size - offset`: no addition, nothing to wrap. Overflowing size arithmetic is behind many real out-of-bounds writes, including the "allocate too little, then write" kind.

Q: `char buf[8]; size_t i; for (i = 0; i < len && i < sizeof(buf); i++) buf[i] = s[i]; buf[i] = '\0';` Where's the out-of-bounds write?
- [ ] In the loop: `i < sizeof(buf)` lets `i` reach 8, so the last copy lands in `buf[8]`
- [ ] Nowhere: the loop is capped at the buffer size, so nothing can overflow
- [ ] Only if `s` isn't NUL-terminated, because then the loop keeps reading past its end
- [x] In `buf[i] = '\0'`: for input of 8 or more characters, the loop ends with `i == 8`, and the terminator lands one byte past the end
> The loop is fine: it stops while `i < 8`, so it writes `buf[0]` to `buf[7]`. The trouble is the line after it, which every reviewer's eyes slide past. When the input fills the buffer, `i` is 8 and the `\0` goes into `buf[8]`, which belongs to whatever sits next door. One zero byte sounds harmless, but off-by-one NUL writes have been turned into full exploits by clobbering the low byte of a saved frame pointer or of the heap allocator's size field; Google Project Zero did the latter in 2014 with glibc's CVE-2014-5119. Leave room for the terminator: copy at most `sizeof(buf) - 1` characters. The loop also stops at `len`, so a missing terminator in `s` isn't the issue here.
