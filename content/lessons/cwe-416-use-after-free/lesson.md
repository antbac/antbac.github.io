<!--
  Sources:
  https://cwe.mitre.org/data/definitions/416.html
  https://www.chromium.org/Home/chromium-security/memory-safety/
  https://nvd.nist.gov/vuln/detail/CVE-2014-1776
  https://kb.cert.org/vuls/id/222929
  https://www.securityweek.com/nasty-ie-zero-day-used-attacks-against-defense-financial-sectors-fireeye
  https://msrc.microsoft.com/blog/2014/05/out-of-band-release-to-address-microsoft-security-advisory-2963983
  https://isc.sans.edu/diary/18057
  https://www.securityweek.com/attackers-fire-windows-xp-users-recently-discovered-ie-zero-day/
  https://krebsonsecurity.com/2014/05/microsoft-issues-fix-for-ie-zero-day-includes-xp-users/
  https://pkg.go.dev/bytes#Buffer.Bytes  (the slice aliases the buffer, valid only until the next modification)
  https://pkg.go.dev/sync#Pool  (safe for use by multiple goroutines simultaneously)
-->
# CWE-416
order: 7
name: Use After Free
short: Use After Free
category: Memory Safety

## Summary
The program frees a block of memory, then keeps using it through a pointer that still holds the old address (a *dangling pointer*). That pointer is a hotel key card you forgot to hand back at checkout. It still opens the door, but the room now belongs to the next guest, and when you "tidy your room" you're rearranging their luggage.

Why doesn't it just crash? Because `free` doesn't demolish the room. It only marks it as vacant, and allocators are thrifty: many hand out the most recently freed block of a matching size first. So the slot is soon occupied again, and an attacker can often decide by whom.

Walk-through: a chat server keeps a `Session` struct per user. One of its fields is a function pointer, `on_timeout`, that a timer calls later. **Free:** the attacker logs out, and the server calls `free(session)`, but forgets to cancel the timer. **Refill:** the attacker sends a message exactly as long as a `Session`, and the allocator stores it in the slot that just became vacant. **Use:** the timer fires and calls `session->on_timeout(...)`. Those 8 bytes are now part of the attacker's message, so the server jumps to an address the attacker typed. The timer did nothing wrong; it just rang the old room number.

The usual causes are boring, which is why the bug is so common. Two parts of the code each think the other one is in charge of the object. An error path frees something and carries on. A callback outlives its object. A C++ reference points into a `std::vector` that has since moved to a bigger block.

In Java, C#, Python, JavaScript and Go, the garbage collector never frees an object your code can still reach, so the classic form can't happen in ordinary code. The pattern sneaks back in with anything you hand back yourself: pooled objects and buffers, disposed objects, native handles. You return the room key, then go back for your toothbrush.

## Impact
Reading through the dangling pointer leaks whatever lives there now. Writing through it corrupts someone else's object. Calling through it, by way of a function pointer or a C++ virtual method table, can let the attacker choose what code runs.

Browsers are the favourite hunting ground, because a web page's JavaScript can create objects of a chosen size, get them freed and refill the holes, all before you've dismissed the cookie banner. When the Chromium project analysed its serious security bugs, around 70% were memory-safety problems, and half of those were use-after-free.

A real incident: **CVE-2014-1776**, a use-after-free in Internet Explorer 6 through 11. In April 2014, FireEye reported that attackers were already using it against IE 9 to 11, targeting US defence and financial companies. Opening a booby-trapped web page was enough. The timing was awful: Windows XP had reached end of support on April 8, only weeks earlier. Microsoft shipped an emergency fix on May 1 and, as an exception, included the freshly retired XP. Even operating systems get called back in after their leaving party.

## Prevention
- Give every allocation exactly one clear owner, the only one allowed to free it. In C++, let the type do the work: `std::unique_ptr` for a single owner, `std::shared_ptr` only when ownership really is shared, and no raw `delete` in application code.
- Cancel timers, callbacks and pending async work before freeing the object they use. Or have them hold a `std::weak_ptr` and check that the object still exists.
- Don't keep pointers, references or iterators into a container across anything that can move or remove elements (`push_back`, `insert`, `erase`, `resize`). Keep an index or an ID and look the element up again.
- Don't let a `std::string_view` or `std::span` outlive the data it looks at. They borrow; they don't own.
- Setting a pointer to `NULL` after `free` is a good habit, but it fixes only that one variable. Every other copy of the address still dangles.
- In garbage-collected languages, return pooled objects and buffers only after their last use (`finally`, `defer`), and copy out any data that has to live longer.
- Run tests and fuzzers with AddressSanitizer. It delays the reuse of freed memory and reports where the block was used, where it was freed and where it was allocated.

## Quiz
Q: A C function calls `free(session)` and a few lines later checks `if (session->is_admin)`. In testing it always worked. What's the actual risk?
- [ ] None: reading freed memory is harmless, only writing to it corrupts anything
- [x] The block may already hold someone else's data, possibly the attacker's, and `is_admin` reads whatever is there
- [ ] `free` zeroes the block, so the check reads `0` and fails safe
- [ ] It will crash with a segmentation fault, so the worst case is a denial of service
> Freed memory usually stays accessible and is quickly reused, so nothing crashes; the check quietly reads the new guest's data. `free` isn't required to clear anything, and normally most of the old bytes stay put until someone overwrites them, which is exactly why it "worked" in testing. And "only a read" is no comfort when that read decides who's an admin.

Q: The code runs `cache->current = p;` and later `free(p); p = NULL;`. A use-after-free is still reported. Why?
- [ ] The block must be zeroed with `memset` before it's freed
- [ ] It's a false alarm: once `p` is `NULL`, any later use crashes immediately and safely
- [ ] `free` should be called twice to make sure the memory is really released
- [x] `cache->current` still holds the old address, because clearing one variable doesn't touch its copies
> A pointer is just an address on a note. Tearing up your note doesn't change the copy in the cache's pocket. Using `p` itself would now crash, but nobody uses `p`; they use `cache->current`. Zeroing the block doesn't help, because its next owner fills it with new data. Freeing twice is a separate bug (CWE-415, double free). Whoever frees the object must also remove it from the cache, or the cache must own it.

Q: Your service is written in Java. Which of these can still give you a use-after-free style bug?
- [x] Returning a pooled `ByteBuffer` to the pool while an async task is still decoding it
- [ ] Setting one variable to `null` while another variable still references the same object
- [ ] Keeping a reference to an object for hours, since the garbage collector eventually frees it anyway
- [ ] None of them: garbage collection rules out the whole pattern
> The garbage collector never frees an object you can still reach, so the second and third are safe (at worst you waste memory). A pool is different, because *you* decide when the buffer is vacant. Once it's back, another connection can borrow and fill it while your task is still reading, and two users' data gets mixed. The collector sees nothing wrong: the buffer is alive and well, just double-booked.

Q: `greeting()` returns a `std::string`. What's wrong with `std::string_view v = greeting();` followed by `print(v);` on the next line?
- [ ] Nothing: a `string_view` keeps its own copy of the text
- [ ] Nothing: `v` keeps the temporary string alive, as a `const std::string&` would
- [x] The returned string is destroyed at the end of the first line, so `v` points at text that no longer exists
- [ ] It's only slow, because the text gets copied twice
> A `string_view` is a pointer and a length: it copies nothing and owns nothing. The temporary string dies at the semicolon and takes its text with it. Binding it to a `const std::string&` really would extend its life, which is what makes this one so easy to believe, but that rule doesn't apply to a `string_view`. Store the result in a `std::string`.

Q: A Go function gets a `bytes.Buffer` from a `sync.Pool`, uses `defer pool.Put(buf)` and ends with `return buf.Bytes()`. Customers sometimes receive each other's statements. What's the fix?
- [ ] Call `buf.Reset()` right after `Get`, so no old data is left in the buffer
- [x] Return a copy of the bytes: `bytes.Clone(buf.Bytes())`
- [ ] Replace `defer` with a `Put` just before the `return`
- [ ] Protect the pool with a mutex, because `sync.Pool` isn't safe for concurrent use
> `buf.Bytes()` isn't a copy. It's a window into the buffer's own memory, and the buffer goes back to the pool as the function returns. The next request writes its statement into the same memory, and the first customer reads it through the window. `Reset` only clears the way for that next write. Moving the `Put` earlier just makes the problem start sooner. `sync.Pool` is already safe for concurrent use; the leftover reference is the bug.
