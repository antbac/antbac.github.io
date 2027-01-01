# CWE-494
applicability: native
context: firmware update on a device, OpenSSL 3 (flash_write is the device's own helper)

## Vulnerable
```cpp
struct Header { uint32_t version; uint32_t size; uint32_t crc; };

bool apply_update(std::span<const uint8_t> file) {
    Header h;
    if (file.size() < sizeof h) return false;
    std::memcpy(&h, file.data(), sizeof h);
    auto image = file.subspan(sizeof h);
    if (image.size() != h.size) return false;

>>>     if (crc32(0, image.data(), image.size()) != h.crc) return false;
    return flash_write(image);
}
```

## Secure
```cpp
struct Header { uint32_t version; uint32_t size; };
constexpr size_t kSigLen = 64;   // Ed25519, at the end of the file

bool apply_update(std::span<const uint8_t> file, EVP_PKEY* release_key, uint32_t current) {
    Header h;
    if (file.size() < sizeof h + kSigLen) return false;
+++     auto body = file.first(file.size() - kSigLen);   // header + image
+++     auto sig = file.last(kSigLen);

+++     std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
+++     if (!ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, release_key) != 1) return false;
+++     if (EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), body.data(), body.size()) != 1) return false;

    std::memcpy(&h, body.data(), sizeof h);
    auto image = body.subspan(sizeof h);
    if (image.size() != h.size) return false;
+++     if (h.version <= current) return false;          // no way back to old bugs
    return flash_write(image);
}
```

## Why
A CRC finds bits that flipped by accident. It has no secret in it, so anybody can calculate the right value for any file. An attacker who can offer the device a file (over the network, or on a USB stick) writes their own firmware, calculates its CRC, puts it in the header, and the device installs it. Using SHA-256 in the header instead would change nothing.

## Fix
Only the holder of the private key can make a signature that fits the public key stored in the device. It covers the header as well as the image, so the version number can't be edited, and the version check refuses an old, genuinely signed release with a known hole. `EVP_DigestVerify` returns `1` for a good signature and `0` or a negative number otherwise, so compare with `1`. The device should also check the signature again each time it starts (secure boot), which is the bootloader's job.
