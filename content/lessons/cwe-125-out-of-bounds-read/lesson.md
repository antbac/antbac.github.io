<!--
  Sources:
  https://cwe.mitre.org/data/definitions/125.html
  https://www.cisa.gov/ncas/alerts/TA14-098A
  https://heartbleed.com/
  https://lwn.net/Articles/593809/
  https://www.cbc.ca/news/heartbleed-bug-shows-governments-slow-to-react-1.2609371
  https://www.ctvnews.ca/canada/cra-says-900-social-insurance-numbers-taken-in-heartbleed-exploit-1.1774708
  https://xkcd.com/1354/
-->
# CWE-125
order: 8
name: Out-of-bounds Read
short: Out-of-bounds Read
category: Memory Safety

## Summary
The program reads past the end (or before the start) of a buffer and treats whatever it finds there as data. Usually the reason is that it believed a length or an index from someone it shouldn't have believed.

Picture a very literal assistant. You hand them a postcard and say "read me the first 500 words." The postcard has 12 words. They read all 12, then carry on reading from whatever is lying next to it on the desk: the HR file, the CEO's password sticky note, the lunch order. They don't skip a beat and they don't complain. That's an out-of-bounds read in C: nothing stops it and nothing crashes, because the memory next to your buffer usually exists and belongs to the same process.

Walk-through: a server supports a "keep-alive" message where the client sends some text plus its length, and the server echoes it back. A normal client sends `length=4, text="bird"` and gets `bird` back. The attacker sends `length=65535, text="bird"`. The server copies 65,535 bytes starting at `bird`, which is 4 bytes of payload and about 64 KB of whatever was nearby on the heap, and sends it all back. ([xkcd 1354](https://xkcd.com/1354/) tells this exact story in six panels.) Other common shapes: an off-by-one loop (`i <= len`), a negative index from a signed integer, a length field in a file format, and a string missing its `\0` handed to `strlen`.

In Java, C#, Python, JavaScript and Go the runtime refuses to read outside an array. The same mistake still leaks data in a different way: if you reuse a buffer and send back more bytes than you filled, the extra bytes are left over from the previous user. Think of a meeting-room whiteboard nobody wipes: you never write outside its frame, but whoever reads "the whole board" also gets the last meeting's layoff plans. Go adds its own twist: a slice can be resliced up to its *capacity*, not just its length, so `packet[2:2+claimed]` can reach into the unused tail of a pooled buffer without any panic.

## Impact
Confidentiality, mostly, and quietly. The attacker reads secrets that happen to sit next to the buffer: session cookies, passwords, private keys. A read doesn't change anything, so it leaves no crash, no corrupted data and usually no log line. Leaked pointers are valuable too: one address tells the attacker where code and data live, which defeats ASLR and turns a separate write bug into a working exploit. If the read wanders into unmapped memory, the process crashes instead.

The textbook case is **Heartbleed** (CVE-2014-0160), which is the keep-alive walk-through above, almost line for line, in OpenSSL's TLS heartbeat code. The missing bounds check was committed on December 31, 2011, shipped in OpenSSL 1.0.1 on March 14, 2012, and sat in a large share of the internet's HTTPS servers for two years. It was reported by Neel Mehta of Google Security and found independently by Codenomicon, and was fixed in OpenSSL 1.0.1g on April 7, 2014. Each heartbeat leaked up to 64 KB, and the attacker could simply ask again, and again. Within days the Canada Revenue Agency announced that someone had used it to take about 900 social insurance numbers from its systems over a six-hour window.

## Prevention
- Never trust a length, count or offset that came from the network or a file. Check it against the number of bytes you actually received or allocated before using it, and drop the message if it doesn't fit.
- Check both ends: reject negative indexes (or use unsigned types consistently) as well as indexes that are too large. Loops over `n` elements run while `i < n`, not `i <= n`.
- Prefer types that carry their own length and accessors that check it: slices, `std::span` with explicit size checks, `.at()`, `Span<T>`, Python slicing.
- When you reuse a buffer, only ever send or parse the part you filled in this round, and clear it before reuse when it held sensitive data. Don't send out buffers from APIs that skip initialisation (`Buffer.allocUnsafe`); that's strictly the related CWE-908 (use of uninitialized resource), but it leaks old memory just the same.
- Fuzz every parser of untrusted input with AddressSanitizer enabled. Out-of-bounds reads don't crash on their own, so without ASan a fuzzer can walk straight past them.

## Quiz
Q: A client's heartbeat packet says "my payload is 65,535 bytes", but only 4 payload bytes arrive. The server replies with 65,535 bytes. What happened?
- [ ] A buffer overflow: the server wrote past the end of its reply buffer
- [ ] Nothing serious: the reply buffer came from `malloc`, so the extra bytes are just zeros
- [x] An out-of-bounds read: the server copied 65,535 bytes starting at the 4-byte payload, sending back whatever memory came after it
- [ ] A denial of service at most: reading past a buffer always crashes the process
> The reply buffer was allocated at the claimed size, so writing into it was fine. The bug is the *source* of the copy, which was read far past its end. `malloc` doesn't zero anything, and the copied bytes came from beyond the packet anyway. Reads past a heap buffer usually stay inside mapped memory, so nothing crashes and the leak goes unnoticed. That's Heartbleed.

Q: Which check actually fixes that heartbeat handler?
- [x] First check the packet has at least 2 bytes, then reject it if `claimed > packet_len - 2`
- [ ] Reject the packet if `claimed == 0`
- [ ] Reject the packet if `claimed > 65535`
- [ ] Allocate the reply with `calloc` so it's zero-filled
> The claimed length has to be compared with what really arrived. A zero-length check misses the attack entirely. `claimed` is a 16-bit field, so it can never exceed 65,535 and that check never fires. `calloc` zeroes the *destination*, but `memcpy` then overwrites it with leaked memory from the source. OpenSSL's fix (and RFC 6520) silently discard a heartbeat whose length doesn't fit.

Q: A Java echo server reads into a 64 KB `scratch` array that it reuses for every connection, then writes back `claimed` bytes from it. Java checks array bounds, so is it safe?
- [ ] Yes: the JVM can't read outside the array, so there's nothing to leak
- [x] No: if fewer than `claimed` bytes arrived, the rest of `scratch` still holds the previous connection's data, and it gets echoed back
- [ ] Yes, as long as `in.read` doesn't throw, because a short read would raise an `EOFException`
> Bounds checking stops reads outside the array, not reads of stale data inside it. The leaked bytes are exactly what Heartbleed leaked, just from inside a Java array instead of from the heap next to it. And `read` doesn't throw on a short read: it returns how many bytes it got, which this code ignores. Read exactly what arrived (`readNBytes`), check it matches the declared length, and don't share scratch buffers between users.

Q: A Go server reads into a pooled 64 KB buffer, takes `packet := buf[:n]`, and echoes `packet[2:2+claimed]`. A client sends 4 payload bytes but claims 4,096. What happens?
- [ ] The slice expression panics, because `2+claimed` is larger than `len(packet)`
- [ ] Go zeroes the part of a buffer past `n` on every `Read`, so the client gets 4 bytes of data and 4,092 zeros
- [x] The client gets 4,096 bytes back: the bounds check compares against `cap(packet)`, which is still 64 KB, so the rest is whatever the buffer's previous user left in it
> Reslicing is allowed up to a slice's capacity, and `buf[:n]` only shortens the length. So no panic happens. `Read` writes the bytes it received and leaves the rest of the buffer alone, so the tail still holds the last connection's data. Check `claimed` against `len(packet) - 2`, and write `buf[:n:n]` so the capacity shrinks too and any over-reach panics instead of leaking.

Q: `int sum = 0; for (int i = 0; i <= n; i++) sum += a[i];` where `a` holds `n` ints. What's wrong?
- [ ] Nothing: `<=` makes sure the last element is included
- [ ] It's only a problem when `n` is 0
- [ ] It's an out-of-bounds *write*, because `sum` is modified
- [x] It reads `a[n]`, one element past the end: an off-by-one out-of-bounds read
> Indexes run from `0` to `n - 1`, so `<=` adds one extra iteration for every `n`, not just 0. The value written is `sum`, a local variable that's fine; the out-of-bounds access is the read of `a[n]`. Here it only gives a wrong total, but the same off-by-one in a copy or a send leaks a byte (or more) of the neighbouring memory. Loop while `i < n`.
