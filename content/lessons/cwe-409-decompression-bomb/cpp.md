# CWE-409
applicability: native
context: zlib, compressed messages from the network

## Vulnerable
```cpp
std::string inflate_message(const std::string &in) {
    z_stream zs{};
    if (inflateInit2(&zs, 15 + 32) != Z_OK) // accept zlib or gzip
        throw std::runtime_error("inflateInit2 failed");
    zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(in.data()));
    zs.avail_in = static_cast<uInt>(in.size());
    std::string out;
    char buf[16384];
    int rc;
    do {
        zs.next_out = reinterpret_cast<Bytef *>(buf);
        zs.avail_out = sizeof buf;
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            throw std::runtime_error("corrupt message");
        }
>>>         out.append(buf, sizeof buf - zs.avail_out);
    } while (rc != Z_STREAM_END);
    inflateEnd(&zs);
    return out;
}
```

## Secure
```cpp
std::string inflate_message(const std::string &in, std::size_t max_out) {
    z_stream zs{};
    if (inflateInit2(&zs, 15 + 32) != Z_OK) // accept zlib or gzip
        throw std::runtime_error("inflateInit2 failed");
    zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(in.data()));
    zs.avail_in = static_cast<uInt>(in.size());
    std::string out;
    char buf[16384];
    int rc;
    do {
        zs.next_out = reinterpret_cast<Bytef *>(buf);
        zs.avail_out = sizeof buf;
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            throw std::runtime_error("corrupt message");
        }
        std::size_t produced = sizeof buf - zs.avail_out;
+++         if (produced > max_out - out.size()) {
+++             inflateEnd(&zs);
+++             throw std::length_error("message too large");
        }
        out.append(buf, produced);
    } while (rc != Z_STREAM_END);
    inflateEnd(&zs);
    return out;
}
```

## Why
The loop inflates 16 KB at a time, which looks careful, but it appends every chunk to `out` until the stream ends. A message of a few megabytes can therefore grow `out` to gigabytes: `std::bad_alloc`, or the kernel's out-of-memory killer, takes the whole server down, not just this connection.

## Fix
The caller now passes the largest message the protocol allows, and the loop stops before `out` would pass it. The comparison is written as `produced > max_out - out.size()`, which can't overflow because `out.size()` never exceeds `max_out`. Chunked inflation is the right design; it only protects you when every chunk is counted against a limit.
