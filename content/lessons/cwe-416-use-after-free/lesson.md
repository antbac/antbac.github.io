<!--
  Sources:
  https://cwe.mitre.org/data/definitions/416.html
  https://www.chromium.org/Home/chromium-security/memory-safety/
  https://nvd.nist.gov/vuln/detail/CVE-2014-1776
  https://kb.cert.org/vuls/id/222929
  https://www.securityweek.com/nasty-ie-zero-day-used-attacks-against-defense-financial-sectors-fireeye
  https://msrc.microsoft.com/blog/2014/05/out-of-band-release-to-address-microsoft-security-advisory-2963983
  https://isc.sans.edu/diary/18057
-->
# CWE-416
order: 7
name: Use After Free
short: Use After Free
category: Memory Safety

## Summary
The program frees a block of memory and then keeps using it through a pointer that still holds the old address. That pointer is a hotel key card you forgot to hand back at checkout. It still opens the door, but the room now belongs to the next guest, and when you "tidy your room" you're rearranging their luggage.

Why is that so bad? Allocators are thrifty. Many of them hand out the most recently freed block of a matching size first, because it's quick and probably still in the CPU cache. So the freed slot rarely stays empty for long, and an attacker can often decide what moves in. Walk-through: a chat server keeps a `Session` struct per user, with a function pointer `on_timeout`. On logout it calls `free(session)`, but a timer still holds the pointer. Between the free and the timer firing, the attacker sends a message exactly `sizeof(Session)` bytes long. The allocator drops that message into the freshly freed slot. The timer fires and calls `session->on_timeout(...)`, which now reads 8 bytes of the attacker's message as the address to jump to. Three steps: **free**, **refill** with attacker data, **use**.

The usual causes are boring, which is why the bug is so common: two parts of the code each think the other one frees the object, an error path that frees and then carries on, a callback or iterator that outlives its object, a C++ reference into a `std::vector` that reallocated. In Java, C#, Python, JavaScript and Go the garbage collector never frees an object you can still reach, so the classic form is impossible. The same pattern comes back with object pools, pooled buffers, disposed objects and native handles: you "return" something and keep using it.

## Impact
Reading through the dangling pointer leaks whatever now lives there. Writing through it corrupts someone else's object. Calling through it, by way of a function pointer or C++ virtual method table, lets the attacker choose what code runs. Browsers are the favourite hunting ground, because a web page's JavaScript can create objects of a chosen size, free them and refill the holes at will. The Chromium project found that around 70% of its high-severity security bugs were memory-safety problems, and half of those were use-after-free.

A real incident: **CVE-2014-1776**, a use-after-free in Internet Explorer 6 through 11. In April 2014 FireEye reported attackers already exploiting it against IE 9 to 11 in targeted attacks on US defence and financial companies, a campaign it named *Operation Clandestine Fox*. A victim only had to open a booby-trapped web page. The timing made it famous: Windows XP had reached end of support on April 8, 2014, only weeks earlier, and this was the first publicly reported hole affecting XP since. Microsoft shipped an out-of-band fix (MS14-021) on May 1, 2014 and, as an exception, included Windows XP anyway.

## Prevention
- Give every allocation exactly one clear owner. In C++, let RAII do the freeing: `std::unique_ptr` for single owners, `std::shared_ptr` only when ownership really is shared, and no raw `delete` in application code.
- Don't hold pointers, references or iterators into a container across anything that can reallocate or remove elements (`push_back`, `insert`, `erase`, `resize`). Keep an index or a stable handle and look the element up again.
- Setting a pointer to `NULL` after `free` helps for that one variable, but every other copy of the address still dangles. Fix the ownership; don't rely on the nulling.
- Cancel timers, callbacks and pending async work before freeing the object they refer to, or make them hold a reference that keeps it alive (`std::weak_ptr` and check it).
- In managed languages, return pooled objects and buffers in a `finally` block after their last use, and never touch a disposed or closed object.
- Test with AddressSanitizer and fuzzing. ASan delays reusing freed memory and reports the exact line of the stale access, along with where the block was freed.

## Quiz
Q: A C function calls `free(session)` and a few lines later checks `if (session->is_admin)`. In testing it always worked. What's the actual risk?
- [ ] None: reading freed memory is harmless, only writing to it corrupts anything
- [x] The block may already belong to a new allocation, possibly one filled with attacker data, so `is_admin` reads whatever byte now sits there
- [ ] `free` zeroes the block, so the check reads `0` and fails safe
- [ ] It will crash with a segmentation fault, so the worst case is a denial of service
> Freed memory usually stays mapped and is quickly reused, so nothing crashes. It just quietly reads someone else's data. `free` doesn't clear the block either: apart from the allocator's own bookkeeping, the old bytes stay put until the next owner overwrites them. "Only a read" is no comfort when that read decides whether you're an admin, or which function to call next.

Q: After `free(p); p = NULL;` the code is still reported for use-after-free. Elsewhere, `cache->current = p;` ran earlier. Why?
- [ ] Setting `p` to `NULL` isn't enough; you must also `memset` the block to zero before freeing it
- [ ] The report is wrong: once `p` is `NULL`, any later use crashes immediately and safely
- [ ] `free` should be called twice to make sure the memory is released
- [x] `cache->current` still holds the old address. Nulling one variable doesn't touch its copies.
> A pointer is just a number, and copying it gives you two numbers. Clearing `p` does nothing to `cache->current`, which now dangles. Zeroing the block first doesn't help, because the allocator reuses it anyway and the next owner fills it with new data. Freeing twice is a separate bug (CWE-415, double free). The real fix is clear ownership: whoever frees the session must also remove it from the cache, or the cache must own it.

Q: Your service is written in Java. Which of these can still give you a use-after-free style bug?
- [x] Returning a pooled `ByteBuffer` to the pool while an async task is still decoding it
- [ ] Setting one variable to `null` while another variable still references the same object
- [ ] Keeping a reference to an object for hours, since the GC eventually frees it anyway
> The garbage collector never frees an object you can still reach, so the other two are safe: the object simply stays alive (at worst a memory leak). A pool is different, because *you* decide when the buffer is "free". Once it's back in the pool, another connection can borrow it and fill it while your task is still reading, and the two users' data gets mixed. Release pooled resources in `finally`, after the last use.
