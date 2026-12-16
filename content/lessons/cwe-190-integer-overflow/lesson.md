<!--
  Sources:
  https://cwe.mitre.org/data/definitions/190.html (Integer Overflow or Wraparound; often a resource-management or execution-control problem when the result is used for a size, index or loop bound)
  https://cwe.mitre.org/top25/archive/2025/2025_onthecusp_list.html (CWE-190 #23 in 2024, just outside the 2025 Top 25)
  https://en.bitcoin.it/wiki/CVE-2010-5139 (value overflow incident, 15 Aug 2010, block 74638: about 184.47 billion BTC created because the output-sum check overflowed; fixed client within about five hours, good chain overtook at height 74691)
  https://peckshield.medium.com/alert-new-batchoverflow-bug-in-multiple-erc20-smart-contracts-cve-2018-10299-511067db6536 (CVE-2018-10299 batchOverflow: amount = cnt * _value wrapped to 0 in BEC batchTransfer; exploited April 2018; exchanges suspended deposits and withdrawals)
  https://db.gcve.eu/vuln/cve-2026-41445 (KissFFT kiss_fftndr_alloc: allocation size overflows a signed 32-bit int, leading to a heap buffer overflow) — an example of the allocation-size pattern that keeps recurring in 2026 advisories
  https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/Math.html#multiplyExact(int,int) (throws ArithmeticException on overflow)
  https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/statements/checked-and-unchecked (C# arithmetic is unchecked by default; CheckForOverflowUnderflow)
  https://go.dev/ref/spec#Integer_overflow (Go: unsigned wraps modulo 2^n, signed wraps two's complement, no panic)
  https://numpy.org/doc/stable/user/basics.types.html#overflow-errors (fixed-width array arithmetic wraps without an error)
  https://wiki.sei.cmu.edu/confluence/display/c/INT30-C.+Ensure+that+unsigned+integer+operations+do+not+wrap
  https://en.cppreference.com/w/cpp/language/operator_arithmetic (signed overflow is undefined behavior; unsigned arithmetic is modulo 2^n; C only guarantees int is at least 16 bits)
  https://cwe.mitre.org/top25/archive/2024/2024_cwe_top25.html (CWE-190 #23 in 2024); the 2025 On the Cusp list covers ranks 26-40
  https://pkg.go.dev/math/bits#Mul64 (unsigned 128-bit product: hi, lo)
  Checked locally (Dec 2026): Java 49999 * 85900 == -53196 and Math.multiplyExact throws "integer overflow"; NumPy 2.5 int32 arrays give the same -53196 with no warning; Node 22: 4294967295 | 0 == -1; Go int64 49999 * 184471130159699 == -9223372036854761315; uint32 65536 * 16385 * 4 == 262144.
-->
# CWE-190
order: 40
name: Integer Overflow or Wraparound
short: Integer Overflow
category: Arithmetic

## Summary
A computer integer is not a mathematical integer. An `int` in Java and C# holds 32 bits (as it does in C and C++ on all mainstream platforms), so the largest value is 2,147,483,647; in Java and C#, one more and it **wraps around** to −2,147,483,648. Go's integers, unsigned types such as C's `uint32_t`, NumPy's `int32` arrays and JavaScript's bitwise operators all wrap the same way, silently, with no exception and no warning. Signed overflow in C and C++ is worse: it is undefined behavior, so it usually wraps in practice, but the compiler may assume it never happens and remove the overflow checks you wrote. The program keeps running with a number that is wrong, and often wrong in the most useful possible direction for an attacker: tiny, zero or negative.

A walk-through: a shop sells a laptop for 49,999 cents and charges `int total = price * quantity`. The handler rejects `quantity <= 0`, so Mallory sends `quantity = 85900`. The real total is 4,294,914,100 cents, which doesn't fit in 32 bits, so it wraps to **−53,196**. The check `balance < total` never rejects her (every balance is bigger than a negative number), and `balance -= total` *adds* $531.96 to her account, along with 85,900 laptops in the order. Every individual line looked fine; the bug lives in the gap between the arithmetic the developer imagined and the arithmetic the machine does.

The other classic is a **size calculation**. A decoder reads `width` and `height` from a file header and allocates `width * height * 4` bytes. With `width = 65536` and `height = 16385` that is 4,295,229,440 bytes in real life, but 262,144 after a 32-bit wrap. The buffer is allocated at the small size, and the loop that copies rows uses the real dimensions, so it writes far past the end: an integer overflow has become a heap buffer overflow. This exact pattern keeps showing up in advisories for image, audio, compression and math libraries.

Related traps: a **narrowing conversion** (`(int) someLong`, Go's `int32(n)`, JavaScript's `x | 0`) throws away the high bits without complaint, and **subtraction** on unsigned values wraps the other way (with a 32-bit unsigned `len = 2`, `len - 4` is 4,294,967,294). Validating the input *before* a conversion and then using the converted value is a check on the wrong number.

## Impact
When the wrapped value is money, a quantity or a balance, the result is business-logic fraud: negative totals that credit the attacker, free goods, or coins created out of nothing. In August 2010 a Bitcoin transaction in block 74638 had two outputs of about 92 billion BTC each; their sum overflowed the 64-bit check that inputs cover outputs, and about 184 billion bitcoins were created (CVE-2010-5139). A fixed client that rejected the block was released about five hours later, and once the corrected chain overtook the bad one the next day, the transaction and its coins disappeared from the block chain. In April 2018 the BEC token's `batchTransfer` computed `amount = cnt * _value`; attackers picked a `_value` that made the product wrap to 0, passed the balance check, and received astronomically large balances; exchanges halted trading in the token (CVE-2018-10299, "batchOverflow").

When the wrapped value is a size, an index or a loop bound, the result is a memory-safety bug in C and C++ (an undersized allocation followed by an out-of-bounds write, often leading to code execution), and a crash, an exception or a denial of service in memory-safe languages. CWE-190 was #23 in the 2024 CWE Top 25 and dropped out of the 2025 Top 25 (MITRE lists it among the "On the Cusp" weaknesses ranked 26 to 40).

## Prevention
- Put a business limit on every number an attacker controls (quantity 1 to 1,000, image sides up to 16,384 pixels) and check it on the value you will actually use, *after* any parsing or conversion. Choose limits so the largest possible result provably fits the type.
- Use overflow-checked arithmetic where results can get large: `Math.multiplyExact`/`addExact`/`toIntExact` in Java, `checked(...)` in C# (or `<CheckForOverflowUnderflow>true</CheckForOverflowUnderflow>` for a whole project), `__builtin_mul_overflow` (GCC, Clang) or C23 `ckd_mul` in C/C++, in Go, a pre-check such as `b != 0 && a > math.MaxInt64/b` for non-negative values, or `math/bits.Mul64` for `uint64` (overflow if the high word is not zero). They turn a silent wrap into an error you can handle.
- Do size arithmetic in a type wide enough for the result (`size_t`, `long`, `int64`) by converting the operands *before* multiplying; `size_t(w * h)` converts after the damage is done.
- Don't let money arithmetic wrap. Store amounts as integer cents in a 64-bit type with sane limits and checked arithmetic, or use `BigDecimal`/`decimal`; never use floats for money either.
- Avoid silent narrowing: `x | 0` and `>>> 0` in JavaScript, `(int)` casts, `int32(...)` in Go. In JavaScript, check `Number.isSafeInteger` instead.
- Fixed-width arrays (NumPy, pandas, typed arrays) don't get Python's or JavaScript's unlimited integers: pick a dtype that fits, or do the money arithmetic in plain Python ints.
- In C and C++, compile tests and fuzzing builds with `-fsanitize=undefined` (catches signed overflow) and, in Clang, `-fsanitize=integer` (also flags unsigned wraps), and fuzz every parser that reads lengths and counts from untrusted input.

## Quiz
Q: A Java shop computes `int total = priceCents * quantity` after checking `quantity > 0`. The price is 49,999 cents. Why can an attacker gain money with `quantity = 85900`?
- [ ] Java throws an exception that skips the balance check
- [x] The product doesn't fit in an `int` and wraps to a negative number, so the balance check passes and subtracting the total credits the account
- [ ] Java rounds large `int` products down to `Integer.MAX_VALUE`
- [ ] It can't; Java integers are arbitrary precision like Python's
> 49,999 × 85,900 = 4,294,914,100, which is more than 2^31 − 1, so Java wraps it to −53,196 without any error. Every balance is greater than a negative total, and `balance -= total` then adds money. `Math.multiplyExact` would throw instead, and a quantity limit makes the overflow impossible.

Q: A C++ image loader runs `uint32_t size = w * h * 4; std::vector<uint8_t> px(size);` and then copies `h` rows of `w * 4` bytes. Which change actually fixes it?
- [ ] `size_t size = w * h * 4;`
- [ ] `size_t size = static_cast<size_t>(w * h * 4);`
- [x] Reject `w` and `h` outside 1 to 16,384, then compute `size_t(w) * h * 4`
- [ ] Use `int` instead of `uint32_t` so the result can be negative
> In the first two options the multiplication still happens in 32 bits and only the already-wrapped result is widened. Bounding both sides first guarantees the real product (at most 1 GiB) fits, and converting `w` to `size_t` before multiplying does the arithmetic in the wider type. A signed `int` overflow is undefined behavior in C++, which is worse, not better.

Q: An Express handler checks `if (req.body.quantity > 0)` and then uses `const qty = req.body.quantity | 0`. What does `quantity: 4294967295` do?
- [ ] It is rejected by the check because it is too large
- [x] It passes the check, and `| 0` truncates it to a 32-bit integer, which is −1
- [ ] JavaScript converts it to `Infinity`
- [ ] It becomes `Number.MAX_SAFE_INTEGER`
> JavaScript numbers are doubles, so the check sees a large positive value. Bitwise operators convert to a 32-bit signed integer, and 4,294,967,295 becomes −1. The check ran on a different number from the one used. Validate the value you use, with `Number.isSafeInteger` and explicit bounds, and don't use `| 0` to "make an integer".

Q: How did the 2018 "batchOverflow" bug in the BEC token let attackers mint huge balances?
- [ ] By reentering the transfer function before the balance was updated
- [ ] By guessing the owner's private key
- [x] `amount = cnt * _value` wrapped to 0, so the "sender has enough" check passed while each receiver was credited the huge `_value`
- [ ] By sending a transaction with a negative gas price
> With two receivers and `_value` = 2^255, the 256-bit product is exactly 2^256, which wraps to 0. The contract checked that the sender's balance covered `amount` (0), then added `_value` to each receiver. The contract imported a safe-math library but didn't use it on that line; checked arithmetic (and Solidity 0.8's default overflow checks) prevents it.

Q: Which language's *default* integer arithmetic raises an error on overflow instead of wrapping silently?
- [ ] C# without any compiler options
- [ ] Go
- [ ] Java
- [x] None of these: all three wrap silently unless you use checked operations
> Java and Go always wrap at run time (Java offers `Math.*Exact`; Go has no checked operators, so you pre-check or use `math/bits`), and C# is unchecked by default unless you write `checked(...)` or turn on `CheckForOverflowUnderflow`. Python's own `int` is unlimited, but NumPy arrays wrap. Don't rely on the language to notice; bound the inputs and use checked operations where it matters.
