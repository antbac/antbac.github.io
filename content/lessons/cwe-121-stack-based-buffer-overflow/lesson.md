<!--
  Sources:
  https://cwe.mitre.org/data/definitions/121.html
  https://www.caida.org/catalog/papers/2003_sapphire/  (Moore et al., "Inside the Slammer Worm": 376-byte worm, single UDP packet to 1434, doubling ~8.5 s, at least 75,000 hosts, >90% of vulnerable hosts within 10 minutes)
  https://css.csail.mit.edu/6.566/2018/readings/slammer.pdf
  https://vuls.cert.org/confluence/display/historical/CERT+Advisory+CA-2003-04+MS-SQL+Server+Worm  (CA-2003-04, 25 Jan 2003)
  https://kb.cert.org/vuls/id/484891  (stack buffer overflow in the SQL Server Resolution Service)
  https://docs.microsoft.com/en-us/security-updates/securitybulletins/2002/ms02-039  (published 24 July 2002)
  https://groups.google.com/g/golang-dev/c/frczlF8OFQ0  (Go 1.18.4/1.17.12: stack exhaustion fixes, CVE-2022-1962 go/parser, CVE-2022-30633 encoding/xml)
  Go stack limit behaviour (1 GB on 64-bit, fatal error, not recoverable) checked with Go 1.24.7.
  https://www.oreilly.com/library/view/the-database-hackers/9780764578014/ch022-sec002.html  (first byte 0x04, rest of the packet copied into a registry key name without a length check; seen in search results only)
  https://www.theregister.com/2003/01/27/atms_isps_hit_by_slammer/  (most of Bank of America's 13,000 ATMs, citing the Washington Post; service back that evening; seen in search results only)
  Checked with gcc 13.3 on x86-64 Linux at -O0: 300 bytes into buf[128] as in the walk-through run a function of the attacker's choice without a canary, and end in "stack smashing detected" with -fstack-protector-strong. The signed-length quiz question did the same in 5 of 6 runs (in the sixth, recv refused the size).
  Python 3.13: the depth() example raises RecursionError at 500 nested levels (7.5 KB of JSON). Node: the countNodes() example overflows at 2,700 levels (40 KB).
-->
# CWE-121
order: 14
name: Stack-based Buffer Overflow
short: Stack-based Buffer Overflow
category: Memory Safety

## Summary
A function has a small array among its local variables, and the program writes more into it than fits. What makes this one famous is the neighbour it tramples.

Calling a function is like a cookbook that says "make the sauce on page 90, then come back to page 12". The program has to remember the "page 12" part, and it jots it down on the *stack*: the scratch paper where each function call keeps its local variables. That note is called the *return address*, and it usually sits a little way past the function's local arrays. Write too much into an array, and you scribble over the note. Now it says "come back to page 666", and the computer, being an obedient cook, goes there.

Walk-through: a server has `char buf[128]`. A client first sends a 4-byte length, then the message itself. An honest client says "5" and sends `hello`. The attacker says "300" and sends 300 bytes. The first 128 fill `buf`. The rest carry on past its end, over other saved values and over the return address, which now holds a number the attacker picked. Nothing looks wrong yet. Then the function finishes, reads its note, and jumps to the attacker's page. The server's mistake was asking a stranger "how much should I write into my own 128-byte array?" and accepting the answer.

Java, C#, Go, Python and JavaScript check array bounds, so their normal code can't scribble over the note. They can still run *out* of scratch paper. A function that calls itself once per nested `[` uses a little more stack for every level, and an attacker can type `[` all day. That bug is a close relative (CWE-674, uncontrolled recursion), and it's what the examples in those languages show. Go's version is the harshest: no `recover()` can save the process.

## Impact
This is the classic route from "bad input" to "the attacker's code is running". Modern defences make it harder: a *canary* (a secret value in front of the return address, checked before returning), a stack that can't be executed, and randomized memory addresses. Determined attackers work around them, for example by jumping into code the program already contains. And a blocked attack still crashes the service.

A real incident: the **SQL Slammer** worm of January 2003. Microsoft SQL Server listened on UDP port 1434 for small questions about its database instances. If a packet started with the byte `0x04`, the server copied the rest into a fixed-size buffer on the stack, without checking the length. Slammer sent a longer "question" that replaced the return address and contained the worm itself. The whole worm was 376 bytes, which is shorter than this paragraph.

Each infected server then fired copies at random addresses as fast as its network allowed. The worm doubled about every 8.5 seconds, and within ten minutes it had hit more than 90% of the vulnerable machines, at least 75,000 in all. Most of Bank of America's 13,000 cash machines couldn't serve customers that day. The patch (MS02-039) had been out for six months, no doubt patiently waiting for the next maintenance window.

## Prevention
- Compare every length with the size of the local array *before* writing. A length field from the network is a claim, not a fact.
- Keep lengths unsigned (`size_t`, `uint32_t`). A signed `-1` passes a "not too big" check, then turns into an enormous size.
- Prefer types that know their own size: `std::string`, `std::vector`, or `std::array` with `.at()`. In C#, assign `stackalloc` to a `Span<T>`, so indexing stays bounds-checked.
- Don't let input decide the size of `alloca` or a variable-length array.
- Keep the safety nets on: `-fstack-protector-strong`, `_FORTIFY_SOURCE`, a non-executable stack (NX) and ASLR. They're seat belts, not brakes: they soften the crash but don't fix the bug.
- In every language, put a limit on recursion over untrusted data: pass a depth counter, or use a loop with your own stack, and reject anything deeper than a real document would be. Even standard libraries forget: Go 1.18.4 (July 2022) had to fix this in `go/parser` (CVE-2022-1962) and `encoding/xml` (CVE-2022-30633).

## Quiz
Q: Why does overflowing a *stack* buffer so often let an attacker run code?
- [x] The address the function will return to is stored on the stack too, just past its local variables
- [ ] Memory on the stack is executable by default on modern systems
- [ ] Stack buffers are bigger than heap buffers, so more attacker data fits
- [ ] The stack belongs to the operating system, so the attacker's code runs as administrator
> Change the return address and the function "returns" wherever the attacker likes. Modern systems mark the stack as non-executable, which is why attackers often jump into the program's existing code instead (return-oriented programming). The size of the buffer doesn't matter, only what sits next to it. And the stack belongs to your program: hijacked code runs with that program's rights, no more and no less.

Q: The program is compiled with stack canaries. Is the overflow fixed?
- [ ] Yes: the canary blocks writes past the end of the buffer
- [ ] Yes, as long as ASLR is enabled too
- [x] No: the write still happens, and the canary only raises the alarm when the function returns
- [ ] No, because canaries only protect heap memory
> The canary sits in front of the return address. If it has changed when the function is about to return, the program aborts, so a takeover becomes a crash, which still takes your service down. It's the dead canary in the mine: useful news, but the gas is already there. An attacker who can leak its value can also write it back unchanged. ASLR is one more hurdle, not a fix. And canaries guard the stack, not the heap.

Q: A teammate adds a length check: `int len = ntohl(net_len); if (len > 128) return; recv(fd, buf, len, 0);` with `char buf[128]`. Is it safe now?
- [ ] Yes: nothing longer than 128 can get past the `if`
- [ ] No: it should be `len >= 128`, to leave room for a terminator
- [ ] Yes, because `recv` refuses to write more than `buf` can hold
- [x] No: the client can send `0xFFFFFFFF`, which becomes `-1`, passes the check and then turns into a gigantic size
> `-1 > 128` is false, so the check waves it through. `recv` takes an *unsigned* size, where `-1` becomes the largest number there is, so it will usually copy everything the attacker sends. Use `uint32_t len` and the same `if` works. Exactly 128 raw bytes do fit, and no terminator is involved because `recv` doesn't add one. And `recv` can't protect `buf`: it only gets a pointer and the size you claim.

Q: A Python API walks user-supplied JSON with a function that calls itself for each nested level. What is its version of this bug?
- [ ] A long string can overwrite the interpreter's return address
- [x] A deeply nested document hits the recursion limit, and the request dies with `RecursionError`
- [ ] None: Python grows the stack as much as needed
- [ ] None: JSON doesn't allow more than 100 nested levels
> Python checks bounds, so nobody gets to edit the return address. But its default limit is about 1,000 nested calls, and a document that exceeds it is only a few kilobytes. Sending it over and over is a cheap way to cause errors. The JSON standard sets no fixed depth, so the limit has to come from you: count levels, and reject documents deeper than any real one.

Q: A Go HTTP handler parses search filters recursively, one call per `(`. Someone POSTs 6 MB of `(`. What happens?
- [ ] Only that request fails: `net/http` recovers panics in handlers and keeps serving
- [ ] Nothing: Go stacks grow on demand, so recursion can't run out
- [x] The stack hits Go's 1 GB limit, and the runtime kills the whole server with `fatal error: stack overflow`
- [ ] The parser overwrites its return address and runs the attacker's code
> Go stacks do grow, but only up to a maximum (1 GB on 64-bit systems), and a few million nested calls get there. The result isn't a panic but a fatal error, so neither `recover()` nor `net/http` can catch it. Every user is disconnected, and the attacker can do it again after the restart. Nothing gets hijacked, because Go checks bounds. Count the depth, and cap the size of the request body.
