# CWE-117
applicability: native
context: C++ text log file

## Vulnerable
```cpp
void logFailedLogin(std::FILE* log, const std::string& user, const std::string& ip) {
    char ts[32];
    std::time_t now = std::time(nullptr);
    std::strftime(ts, sizeof ts, "%FT%TZ", std::gmtime(&now));
>>>     std::fprintf(log, "%s WARN login failed user=%s ip=%s\n", ts, user.c_str(), ip.c_str());
}
```

## Secure
```cpp
// Printable ASCII passes through; everything else (CR, LF, ESC, quotes, UTF-8 bytes) becomes \xNN.
std::string forLog(std::string_view s) {
    std::string out;
    for (unsigned char c : s.substr(0, 64)) {
+++         if (c < 0x20 || c >= 0x7f || c == '"' || c == '\\') {
            char buf[5];
            std::snprintf(buf, sizeof buf, "\\x%02x", c);
            out += buf;
        } else {
            out += static_cast<char>(c);
        }
    }
    return out;
}

void logFailedLogin(std::FILE* log, const std::string& user, const std::string& ip) {
    char ts[32];
    std::time_t now = std::time(nullptr);
    std::strftime(ts, sizeof ts, "%FT%TZ", std::gmtime(&now));
+++     std::fprintf(log, "%s WARN login failed ip=%s user=\"%s\"\n", ts, ip.c_str(), forLog(user).c_str());
}
```

## Why
`%s` writes the username raw. A newline lets the attacker append a forged line to the log, and ESC sequences (`\x1b[...`) are executed by the terminal of anyone who runs `tail -f` or `cat` on the file, hiding or rewriting lines.

## Fix
`forLog` escapes every byte that isn't printable ASCII, plus the quote and backslash, and caps the length, so the username stays inside its quotes on one line. Non-ASCII bytes are escaped too, which also covers UTF-8 line separators and 8-bit control codes.
