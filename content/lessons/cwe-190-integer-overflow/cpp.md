# CWE-190
applicability: native
context: C++17, image decoder

## Vulnerable
```cpp
struct Header { uint32_t width, height; };

std::vector<uint8_t> load_rgba(std::istream& in) {
    Header h{};
    in.read(reinterpret_cast<char*>(&h), sizeof h);
>>>     uint32_t size = h.width * h.height * 4;
    std::vector<uint8_t> pixels(size);
    for (uint32_t y = 0; y < h.height; ++y) {
        uint8_t* row = pixels.data() + size_t(y) * h.width * 4;
        in.read(reinterpret_cast<char*>(row), size_t(h.width) * 4);
    }
    return pixels;
}
```

## Secure
```cpp
struct Header { uint32_t width, height; };
constexpr uint32_t kMaxSide = 16384;

std::vector<uint8_t> load_rgba(std::istream& in) {
    Header h{};
    in.read(reinterpret_cast<char*>(&h), sizeof h);
+++     if (!in || h.width == 0 || h.height == 0 || h.width > kMaxSide || h.height > kMaxSide)
+++         throw std::runtime_error("bad image dimensions");
+++     size_t size = size_t(h.width) * h.height * 4;  // at most 1 GiB, fits in size_t
    std::vector<uint8_t> pixels(size);
    for (uint32_t y = 0; y < h.height; ++y) {
        uint8_t* row = pixels.data() + size_t(y) * h.width * 4;
        in.read(reinterpret_cast<char*>(row), size_t(h.width) * 4);
    }
    return pixels;
}
```

## Why
The size is computed in 32-bit unsigned arithmetic, which wraps. A file claiming 65536 × 16385 pixels gets a 262,144-byte buffer, but the loop writes 16,385 rows of 262,144 bytes each, overflowing the heap with attacker-controlled file data.

## Fix
Both dimensions are checked against a sane limit first, so the real product is at most 1 GiB, and `size_t(h.width)` makes the multiplication happen in the wider type rather than widening an already-wrapped result. Without a tight limit, use `__builtin_mul_overflow` to detect the overflow.
