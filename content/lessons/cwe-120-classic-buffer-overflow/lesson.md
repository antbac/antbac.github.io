<!--
  Sources:
  https://cwe.mitre.org/data/definitions/120.html
  https://www.cerias.purdue.edu/techreports-ssl/public/823.pdf  (Spafford, "The Internet Worm Program: An Analysis", Nov 1988)
  https://www.ecb.torontomu.ca/~elf/hack/iworm.html  (fingerd reads into a 512-byte buffer with no limit)
  https://www.cs.swarthmore.edu/~newhall/readings/worm.pdf  (gets() in fingerd)
  https://www.tomshardware.com/tech-industry/cyber-security/on-this-day-in-1988-the-morris-worm-slithered-out-and-sparked-a-new-era-in-cybersecurity-10-percent-of-the-internet-was-infected-within-24-hours
  https://www.upi.com/Archives/1990/01/22/A-federal-jury-Monday-convicted-Robert-Tappan-Morris-on/8786632984400/
  The 6,000 figure is a contemporary estimate (about 10% of roughly 60,000 hosts), not a count.
  https://seclab.cs.ucdavis.edu/projects/vulnerabilities/doves/1.html  (fingerd: gets() has no bounds check, return address overwritten, fix is fgets)
  https://www.rapid7.com/blog/post/2019/01/02/the-ghost-of-exploits-past-a-deep-dive-into-the-morris-worm/  (512-byte stack buffer, gets)
  https://phrack.org/issues/24/12  (February 1989: Herbert Zinn found guilty under the Computer Fraud and Abuse Act, a year before Morris; seen in search results only)
  Checked with Ubuntu gcc 13.3: the 32-character strcpy gives is_admin = 0 at -O0 and at -O2 -U_FORTIFY_SOURCE; plain -O2 (Ubuntu turns on _FORTIFY_SOURCE) aborts with "buffer overflow detected".
  The is_admin values (35 'A's give 0x00414141, a 32-character name turns 1 into 0) checked with gcc on x86-64.
-->
# CWE-120
order: 11
name: Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')
short: Classic Buffer Overflow
category: Memory Safety

## Summary
The program copies input into a fixed-size buffer and never asks "will this fit?". It's a coffee machine told to "pour until the pot is empty": the size of your cup never enters the conversation, and your desk gets the rest.

The textbook case is `strcpy(name, input)`. In C, a string has no length attached. It simply ends at the first zero byte (the *NUL terminator*), so `strcpy` copies until it meets one. Nobody told it how big `name` is, and it's too polite to mention that. Anything that doesn't fit lands in whatever sits next to `name` in memory: another variable, a pointer, or the address the function returns to.

Walk-through: a `struct user` holds `char name[32]`, followed directly by `int is_admin`, which is `0` for normal people. The sign-up form copies the username with `strcpy`. An attacker registers with a name of 35 capital A letters. The first 32 fill `name`. The last three, plus the terminator, land on `is_admin`, which now reads `0x00414141` (`0x41` is the letter `A`). C treats any nonzero number as true, so the attacker is an admin. No shellcode, no hacking montage, just a long name.

`strcat`, `sprintf` and `gets` share the same blind spot. `strncpy` looks like the grown-up in the room, but it has its own trap: when the input fills the buffer, it leaves out the terminator, and the next string function reads straight off the end. The overflow itself is one common way to cause an out-of-bounds write (CWE-787).

## Impact
It depends on who lives next door. Overwrite a flag such as `is_admin` and a long username becomes an admin login. Overwrite a return address or function pointer and the attacker picks what code runs next. On a lucky day, the program merely crashes.

A real incident: the **Morris worm** of November 1988. The Unix `fingerd` service answered questions like "who is logged in?", and it read each question with `gets()` into a 512-byte buffer on the stack. The worm asked a longer question. The extra bytes replaced the function's return address, so instead of returning, `fingerd` ran instructions hidden inside the question. This was only one of the worm's ways in, but together they reached an estimated 6,000 machines, roughly a tenth of the internet at the time. Its author, Robert Tappan Morris, was one of the first people convicted under the US Computer Fraud and Abuse Act. The cure for that line of `fingerd` is to use `fgets`, which has to be told the size of the buffer.

## Prevention
- Ban the copies that can't know when to stop: `gets` (removed from the language in C11), `strcpy`, `strcat` and `sprintf`. Compiler warnings and linters can enforce the ban, so nobody has to be the office nag.
- Give every copy the *destination's* size: `snprintf(buf, sizeof buf, "%s", input)`, or `memcpy` after checking the length. The size of the input is the attacker's number, not yours.
- Leave room for the terminator: `char name[32]` holds 31 characters. The 32nd seat is taken.
- Don't treat `strncpy` as the safe `strcpy`: it can leave the result unterminated.
- Decide on purpose what happens to input that's too long. Rejecting it is usually best, because a silently shortened username or path may match somebody else's.
- Beware `sizeof` on a pointer: inside a function that receives `char *buf`, `sizeof buf` is the size of the pointer (8 on 64-bit), not of the buffer. Pass the size as a parameter.
- In C++, use `std::string`, which grows to fit.
- Add safety nets for what slips through: `_FORTIFY_SOURCE`, stack protectors, and fuzzing under AddressSanitizer.

## Quiz
Q: Which line safely copies a user-supplied name into `char name[32]`?
- [ ] `strncpy(name, input, sizeof name);`
- [ ] `if (strlen(input) <= 32) strcpy(name, input);`
- [x] `snprintf(name, sizeof name, "%s", input);`
- [ ] `memcpy(name, input, strlen(input) + 1);`
> `snprintf` writes at most 31 characters plus the terminator and cuts off the rest. `strncpy` adds no terminator when the input is 32 characters or longer, so later reads run off the end. The `<= 32` check is off by one: a 32-character name plus its terminator needs 33 bytes. `memcpy` sized by the *source* is just `strcpy` in a fake moustache.

Q: Why was `gets()` removed from C, while `fgets()` is still fine?
- [x] `gets()` is never told the buffer size, so no caller can use it safely
- [ ] `gets()` is safe only for keyboard input, and programs now read from networks
- [ ] `gets()` forgets to add the terminating NUL
- [ ] `gets()` was slow, because it reads one character at a time
> `fgets(buf, sizeof buf, stdin)` knows where to stop. `gets(buf)` gets only a pointer and reads until a newline, so whoever types decides how much is written. A keyboard is no safer: people can hold down a key, and input can be piped in from anywhere. `gets` does add the terminator, just possibly in someone else's memory. Speed had nothing to do with it.

Q: `struct user` holds `char name[32]` followed directly by `int is_admin`. An existing admin (`is_admin` is `1`) changes their name with `strcpy(u->name, input)` to one that is exactly 32 characters long. What happens on a little-endian PC, if the program was built without `_FORTIFY_SOURCE`?
- [ ] Nothing bad: 32 characters fit in 32 bytes
- [ ] `strcpy` notices the buffer is full and leaves out the terminator
- [ ] The program always crashes with a segmentation fault, because it wrote past the end
- [x] The terminator is written into `is_admin`, which becomes `0`: they just demoted themselves
> The name fits, but its terminator is byte number 33. It lands on the first byte of `is_admin`, turning `1` into `0`. `strcpy` can't notice a full buffer because it never learns the size, and leaving out the terminator is `strncpy`'s trick. There's usually no segfault either: that needs memory the program isn't allowed to touch, and `is_admin` is perfectly writable. One stray zero byte is enough for a real bug. With `_FORTIFY_SOURCE`, which some Linux distributions switch on by default in optimised builds, this `strcpy` can be caught and the program aborted: still a crash, but not a silent demotion.

Q: What's wrong with this helper? `void copy_name(char *dst, const char *src) { snprintf(dst, sizeof dst, "%s", src); }`
- [ ] Nothing: `snprintf` is always bounds-checked
- [x] `sizeof dst` is the size of the pointer, not of the buffer it points to
- [ ] It should use `"%32s"` to limit the name to 32 characters
- [ ] It should pass `strlen(src) + 1` as the size, so the whole name fits
> Inside the function, `dst` is only a pointer, so `sizeof dst` is 8 on a 64-bit system. Names get cut to 7 characters, and a destination smaller than 8 bytes can still overflow. `snprintf` is only as safe as the size you give it. `%32s` sets a *minimum* width (padding), not a maximum. `strlen(src) + 1` lets the input choose its own limit, which is `strcpy` with extra steps. Pass the real buffer size as a parameter.
