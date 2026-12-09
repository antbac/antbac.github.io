# CWE-1333
applicability: native
context: std::regex / RE2

## Vulnerable
```cpp
bool parse_header(const std::string &line, std::string &name, std::string &value) {
>>>     static const std::regex header_re(R"(^(\S+\s?)+:\s(.*)$)");
    std::smatch m;
>>>     if (!std::regex_match(line, m, header_re))
        return false;
    name = m[1].str();
    value = m[2].str();
    return true;
}
```

## Secure
```cpp
#include <re2/re2.h>

bool parse_header(const std::string &line, std::string &name, std::string &value) {
+++     if (line.size() > 8192)
        return false;
+++     static const RE2 header_re(R"(([^:\s]+):\s(.*))");
+++     return RE2::FullMatch(line, header_re, &name, &value);
}
```

## Why
`(\S+\s?)+` can split a run of non-space characters between repetitions in exponentially many ways, and `\S` even includes the `:`. A header line of 22 letters with no `: ` took about 0.16 seconds with libstdc++, and each extra two letters multiply that by four. The libstdc++ matcher is also recursive, so very long lines can overflow the stack.

## Fix
The header name is now `[^:\s]+`, which can't swallow the separator, so there is one way to match. RE2 runs in time linear in the input and never recurses on it, and the length limit (which a header parser needs anyway) caps the work per line.
