# CWE-307
applicability: native
context: Firmware of a door lock with a keypad (Flash keeps its data without power)

## Vulnerable
```cpp
constexpr std::uint32_t kMaxFailures = 10;

bool try_pin(Flash& flash, const std::string& pin) {
    const std::uint32_t failures = flash.read_failures();
    if (failures >= kMaxFailures)
        return false;                       // locked until the owner resets it

    if (pin_matches(flash, pin)) {
        flash.write_failures(0);
        return true;
    }
    signal_error();                         // red light and a beep
>>>     flash.write_failures(failures + 1);
    return false;
}
```

## Secure
```cpp
constexpr std::uint32_t kMaxFailures = 10;

bool try_pin(Flash& flash, const std::string& pin) {
    const std::uint32_t failures = flash.read_failures();
    if (failures >= kMaxFailures)
        return false;                       // locked until the owner resets it

+++     if (!flash.write_failures(failures + 1))
+++         return false;                       // can't count it, so don't check it
    if (pin_matches(flash, pin)) {
        flash.write_failures(0);
        return true;
    }
    signal_error();                         // red light and a beep
    return false;
}
```

## Why
The failure is written down *after* the lock has shown that the PIN was wrong. An attacker who controls the power waits for the red light and cuts the power at once. When the lock starts again, the failure was never saved, so they can try all 10,000 four-digit PINs. In 2015 a device called IP Box was shown doing this to an iPhone: it cut the power after each wrong PIN, before the attempt reached the flash memory.

## Fix
Every attempt is counted as a failure before the PIN is looked at, and the count goes back to zero only if the PIN was right. Cutting the power now costs the attacker a try. If the write itself fails, the PIN isn't checked at all. `write_failures` must return only when the data is really stored, not when it's waiting in a buffer. A web server needs the same order, count first and compare second, but there the counting must also be one atomic step. This lock handles one PIN at a time; on a server, parallel guesses could all read the same old count.
