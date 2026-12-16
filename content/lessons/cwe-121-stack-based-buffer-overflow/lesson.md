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
-->
# CWE-121
order: 14
name: Stack-based Buffer Overflow
short: Stack-based Buffer Overflow
category: Memory Safety

## Summary
A local array, which lives on the stack, gets written past its end. The stack is a dangerous place to overflow because of who lives next door. Each function call gets a *stack frame* holding its local variables and, just beyond them, the *return address*: the note saying "when you're done, continue from here". Overflow a local buffer and you write straight toward that note. Think of a sat-nav whose "home" address can be edited by anyone in the back seat.

Walk-through: a server declares `char buf[128]`, reads a 4-byte length field from the client, then reads that many bytes into `buf`. The attacker claims 300 bytes and sends them. Bytes 1 to 128 fill the buffer as intended. The rest overwrite saved registers and then the return address, with a value the attacker chose. When the function finishes, it doesn't go back to its caller; it goes wherever the attacker pointed it. The server asked the client "how big is your message?" and believed the answer.

Java, C#, Go, Python and JavaScript check array bounds, so in those languages the stack risk is running *out* of it instead: recursing through attacker-nested input like `[[[[[…]]]]]` until the program throws `StackOverflowError` or `RecursionError` (closely related to CWE-674). Go is the harshest: its stacks grow up to 1 GB, and then the whole process dies with `fatal error: stack overflow`, which no `recover()` can catch.

## Impact
This is the classic route from "bad input" to "attacker's code runs". Modern defences (stack canaries, non-executable stacks, address randomization) make exploitation harder, but attackers chain around them by reusing code already in the program, and even a blocked exploit still crashes the service. In January 2003 the SQL Slammer worm fit its entire attack, all 376 bytes of it, into a single UDP packet sent to port 1434. That's less text than this paragraph. The packet overflowed a buffer in Microsoft SQL Server's Resolution Service (CERT classed it as a stack buffer overflow), and the worm then fired copies at random addresses as fast as the network allowed. Its population doubled about every 8.5 seconds: within ten minutes it had reached more than 90% of the vulnerable machines, at least 75,000 hosts in all. The patch (MS02-039) had been available since July 2002: six months of "we'll install it next maintenance window".

## Prevention
- Check every length against the size of the local array before writing, and never let a length field from the network decide how much to copy.
- Prefer types that know their size: `std::string`, `std::vector`, `std::array` with `.at()`. In C#, assign `stackalloc` to a `Span<T>` so indexing stays bounds-checked.
- Don't size `alloca` or variable-length arrays from attacker input.
- Compile with `-fstack-protector-strong` and `_FORTIFY_SOURCE`, and keep NX and ASLR enabled. They make exploitation harder but don't fix the bug.
- In memory-safe languages, walk untrusted nested data iteratively, or pass a depth counter and reject anything deeper than a real document would ever be. Standard libraries get this wrong too: in July 2022 Go 1.18.4 fixed stack exhaustion in `go/parser` (CVE-2022-1962) and `encoding/xml` (CVE-2022-30633), among others.

## Quiz
Q: The binary is compiled with stack canaries. Is the stack overflow fixed?
- [ ] Yes: the canary blocks writes past the end of the buffer
- [ ] Yes, as long as ASLR is enabled too
- [x] No: the overflow still happens; the canary only detects it when the function returns, and aborts
- [ ] No, because canaries only protect heap memory
> A canary is a secret value placed between the local variables and the return address and checked just before the function returns. If it changed, the program aborts, which turns code execution into a crash (still a denial of service). It doesn't stop the write, it can't protect other locals that are used before the check (such as a function pointer), and an attacker who leaks the canary can write it back unchanged. ASLR adds a separate hurdle but doesn't remove the bug, and canaries protect the stack, not the heap.

Q: Why does overflowing a *stack* buffer so often lead to code execution?
- [x] The function's return address is stored in the same stack frame, just past its local variables
- [ ] Stack memory is executable by default on modern systems
- [ ] Stack buffers are larger than heap buffers, so more data fits in the overflow
> Overwrite the saved return address and the function "returns" wherever the attacker likes. Modern systems actually mark the stack non-executable (NX), which is why attackers now jump into existing code instead (return-oriented programming). Buffer size is irrelevant: what matters is what sits next to the buffer.

Q: A Python API recursively walks user-supplied JSON. What's its version of a stack overflow?
- [ ] A long string can overwrite the interpreter's return address
- [x] A deeply nested document like `[[[[…]]]]` exceeds the recursion limit and raises `RecursionError`, crashing the request
- [ ] None: Python grows the stack as much as needed
> Python checks bounds, so there's no stack smashing. But its default recursion limit is about 1,000 frames, and a document nested a few thousand levels deep is only a few kilobytes. Repeat that request and workers keep failing: a denial of service. Walk the structure iteratively and reject anything deeper than a real document would ever be.

Q: A Go HTTP handler parses user-supplied filter expressions recursively, one call per `(`. Someone POSTs 6 MB of `(`. What happens?
- [ ] Only that request fails: `net/http` recovers panics in handlers and keeps serving
- [ ] Nothing: Go stacks grow on demand, so recursion can't run out
- [ ] The parser overwrites its return address and runs the attacker's code
- [x] The goroutine's stack hits Go's 1 GB limit and the runtime kills the whole server with `fatal error: stack overflow`
> Go stacks do grow, but only up to a maximum (1 GB on 64-bit), and a few million nested calls reach it. That isn't a panic but a fatal runtime error, so neither `recover()` nor `net/http`'s per-request recovery can catch it: every user is disconnected, and the attacker can repeat it after each restart. There's no memory corruption, because Go checks bounds. Pass a depth counter and reject deep nesting, and cap the request body size.
