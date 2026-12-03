# CWE-22
applicability: native
context: C++17 std::filesystem

## Vulnerable
```cpp
namespace fs = std::filesystem;
const fs::path base = "/srv/app/files";

std::string read_file(const std::string& name) {
>>>     std::ifstream in(base / name, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
}
```

## Secure
```cpp
namespace fs = std::filesystem;
const fs::path base = fs::canonical("/srv/app/files");

std::optional<std::string> read_file(const std::string& name) {
+++     fs::path target = fs::weakly_canonical(base / name);       // resolves .. and symlinks
+++     auto [b, t] = std::mismatch(base.begin(), base.end(), target.begin(), target.end());
+++     if (b != base.end() || !fs::is_regular_file(target))      // must stay under base
+++         return std::nullopt;
    std::ifstream in(target, std::ios::binary);
    return std::string{std::istreambuf_iterator<char>(in), {}};
}
```

## Why
`../../etc/passwd` escapes the directory, and `base / "/etc/passwd"` *replaces* the base entirely because the right-hand side is absolute.

## Fix
Canonicalize the final path and compare it component-by-component with the canonical base. On Linux, `openat2()` with `RESOLVE_BENEATH` enforces this in the kernel.
