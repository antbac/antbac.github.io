<!--
  Sources:
  https://cwe.mitre.org/data/definitions/120.html
  https://www.cerias.purdue.edu/techreports-ssl/public/823.pdf  (Spafford, "The Internet Worm Program: An Analysis", Nov 1988)
  https://www.ecb.torontomu.ca/~elf/hack/iworm.html  (fingerd reads into a 512-byte buffer with no limit)
  https://www.cs.swarthmore.edu/~newhall/readings/worm.pdf  (gets() in fingerd)
  https://www.tomshardware.com/tech-industry/cyber-security/on-this-day-in-1988-the-morris-worm-slithered-out-and-sparked-a-new-era-in-cybersecurity-10-percent-of-the-internet-was-infected-within-24-hours
  https://www.upi.com/Archives/1990/01/22/A-federal-jury-Monday-convicted-Robert-Tappan-Morris-on/8786632984400/
  The 6,000 figure is a contemporary estimate (about 10% of roughly 60,000 hosts), not a count.
-->
# CWE-120
order: 11
name: Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')
short: Classic Buffer Overflow
category: Memory Safety

## Summary
The program copies input into a fixed-size buffer and never asks "will this fit?". The textbook case is `strcpy(name, input)`. `strcpy` keeps copying until it meets a NUL byte, and nobody ever told it how big `name` is. Declare `char name[32]`, send a 200-character name, and the extra 168 bytes spill into whatever sits next to `name` in memory: another variable, a pointer, or the function's return address. It's a coffee machine told to "pour until the pot is empty": the size of your cup never enters the conversation, and your desk gets the rest.

Walk-through: a `struct user` holds `char name[32]` followed by `int is_admin`. The sign-up form copies the username with `strcpy`. An attacker registers as 35 `A`s. The first 32 fill `name`; the last three, plus the terminating NUL, land on `is_admin`, which now reads `0x00414141`. C treats any nonzero number as true, so the attacker has just typed their way into the admin panel. No shellcode, no hacking montage, just a long name.

`strcat`, `sprintf` and `gets` share the same blind spot. Even `strncpy` is less safe than its name suggests: when the input fills the buffer, it leaves out the terminating NUL, and the next string function reads straight off the end. A classic buffer overflow is the most common way to cause an out-of-bounds write (CWE-787).

## Impact
What gets overwritten decides what happens. Overwrite a neighbouring flag such as `is_admin` and a long username becomes an admin login. Overwrite a return address or function pointer and the attacker decides what code runs next. On a lucky day, the program merely crashes. In November 1988 the Morris worm used exactly this bug as one of its ways in: the Unix `fingerd` service read requests with `gets()` into a 512-byte buffer on the stack, so the worm sent a longer request whose extra bytes rewrote the stack frame and ran the worm's own instructions. An estimated 6,000 machines, about a tenth of the internet at the time, were infected within a day, and Robert Morris became the first person convicted under the US Computer Fraud and Abuse Act.

## Prevention
- Ban the unbounded copies: `gets` (removed from the language in C11), `strcpy`, `strcat` and `sprintf`. Compiler warnings and linters can enforce the ban.
- Every copy must know the *destination's* size: `snprintf(buf, sizeof buf, "%s", input)`, or `memcpy` only after checking the length. Don't treat `strncpy` as the safe version: it can leave the result unterminated.
- Decide on purpose what happens to input that's too long: reject it (usually best) or truncate it deliberately. Never copy and hope.
- Beware `sizeof` on a pointer: inside a function that receives `char *buf`, `sizeof buf` is the pointer size (8 on 64-bit), not the buffer size. Pass the size as a parameter.
- In C++, use `std::string`, which grows to fit. Catch what slips through with `_FORTIFY_SOURCE`, stack protectors, and fuzzing under AddressSanitizer.

## Quiz
Q: Which line safely copies a user-supplied name into `char name[32]`?
- [ ] `strncpy(name, input, sizeof name);`
- [ ] `if (strlen(input) <= 32) strcpy(name, input);`
- [x] `snprintf(name, sizeof name, "%s", input);`
- [ ] `memcpy(name, input, strlen(input) + 1);`
> `snprintf` writes at most 31 characters plus the terminator and truncates the rest. `strncpy` fills all 32 bytes and adds no NUL when the input is 32 characters or longer, so later reads run off the end. The `<= 32` check is off by one: a 32-character name plus its NUL needs 33 bytes. `memcpy` sized by the *source* is just `strcpy` in a disguise.

Q: Why was `gets()` removed from C entirely, while `fgets()` is still fine?
- [x] `gets()` isn't told the buffer size, so nothing can stop it overflowing
- [ ] `gets()` is too slow because it reads one character at a time
- [ ] `gets()` can't read from network connections
> `fgets(buf, sizeof buf, stdin)` knows where to stop. `gets(buf)` only gets a pointer and reads until a newline, so whoever controls the input decides how much is written. Speed has nothing to do with it, and network input was precisely the problem: `fingerd`'s `gets()` read from the network, which is how the Morris worm got in.

Q: What's wrong with this helper? `void copy_name(char *dst, const char *src) { snprintf(dst, sizeof dst, "%s", src); }`
- [ ] Nothing: `snprintf` is always bounds-checked
- [x] `sizeof dst` is the size of the pointer, not of the buffer it points to
- [ ] It should use `"%32s"` to limit the name to 32 characters
> An array passed to a function decays to a pointer, so `sizeof dst` is 8 on a 64-bit system: names get cut to 7 characters, and any destination smaller than 8 bytes overflows. `snprintf` is only as safe as the size you give it. `%32s` sets a *minimum* width (padding), not a maximum. Pass the real buffer size as a parameter.
