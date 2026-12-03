# CWE-121
order: 14
name: Stack-based Buffer Overflow
short: Stack-based Buffer Overflow
category: Memory Safety

## Summary
A local array, which lives on the stack, gets written past its end. The stack is a dangerous place to overflow because of what lives next door. Each function call gets a stack frame holding its local variables and, just beyond them, the *return address*: the note saying "when you're done, continue from here". Overflowing a local buffer writes straight toward that note. Example: a server declares `char buf[128]` and then receives as many bytes as the client's length field says. The attacker claims 300 bytes and sends them: 128 fill the buffer, and the rest overwrite saved registers and the return address with a value of the attacker's choosing. When the function finishes, it doesn't go back to its caller but to wherever the attacker pointed it. Think of a sat-nav whose "home" address can be edited by anyone sitting in the back seat. Java, C#, Python and JavaScript check array bounds, so in those languages the stack risk is running *out* of it instead: recursing through attacker-nested JSON until the program throws `StackOverflowError` or `RecursionError` (closely related to CWE-674).

## Impact
This is the classic route from "bad input" to "attacker's code runs". Modern defences (stack canaries, non-executable stacks, address randomization) make exploitation harder, but attackers chain around them by reusing code already in the program, and even a blocked exploit still crashes the service. In January 2003 the SQL Slammer worm fit its entire attack into one 376-byte UDP packet sent to port 1434. The packet overflowed a buffer in Microsoft SQL Server's Resolution Service (CERT classed it as a stack buffer overflow), and the worm then fired copies at random addresses as fast as the network allowed. Its population doubled about every 8.5 seconds and it infected at least 75,000 hosts within ten minutes, more than 90% of the vulnerable machines. The patch (MS02-039) had been available since July 2002.

## Prevention
- Check every length against the size of the local array before writing, and never let a length field from the network decide how much to copy.
- Prefer types that know their size: `std::string`, `std::vector`, `std::array` with `.at()`. In C#, assign `stackalloc` to a `Span<T>` so indexing stays bounds-checked.
- Don't size `alloca` or variable-length arrays from attacker input.
- Compile with `-fstack-protector-strong` and `_FORTIFY_SOURCE`, and keep NX and ASLR enabled. They make exploitation harder but don't fix the bug.
- In managed languages, walk untrusted nested data iteratively with an explicit depth limit instead of recursing.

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
