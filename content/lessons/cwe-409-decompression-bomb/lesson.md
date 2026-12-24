<!--
  Sources:
  https://cwe.mitre.org/data/definitions/409.html (CWE-409 Improper Handling of Highly Compressed Data (Data Amplification))
  https://github.com/urllib3/urllib3/security/advisories/GHSA-2xpw-w6gg-jr37 (CVE-2025-66471: urllib3 >= 1.0, < 2.6.0, streaming API fully decoded a small amount of highly compressed data in one operation even when the caller asked for a small chunk; fixed in 2.6.0, published 5 December 2025; CVSS 4.0 8.9)
  https://nvd.nist.gov/vuln/detail/CVE-2025-66471 (classified as CWE-409)
  https://openwall.com/lists/oss-security/2025/12/05/4 (same release also fixed CVE-2025-66418, an unlimited number of chained Content-Encoding steps)
  https://nvd.nist.gov/vuln/detail/CVE-2025-32949 (PeerTube user import, zip bomb fills the disk, yauzl has no zip bomb protection; fixed in 7.1.1)
  https://research.jfrog.com/vulnerabilities/peertube-archive-resource-exhaustion/ (reported by JFrog; user import enabled by default)
  https://www.usenix.org/conference/woot19/presentation/fifield (D. Fifield, "A better zip bomb", WOOT 2019: overlapping files, DEFLATE ratio limit of 1032, zblg.zip 10 MB -> 281 TB, zbxl.zip 46 MB -> 4.5 PB, 42.zip only reaches 4.5 PB when its nested layers are unzipped recursively)
  https://docs.python.org/3/library/zlib.html#zlib.Decompress.decompress (max_length and unconsumed_tail)
  https://nodejs.org/api/zlib.html#class-options (maxOutputLength, added in v14.10.0 / v12.19.0, ERR_BUFFER_TOO_LARGE)
  https://pkg.go.dev/compress/gzip#Reader.Multistream (multistream on by default)
  https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/zip/ZipEntry.html#getSize() (-1 if not known)
  https://learn.microsoft.com/dotnet/api/system.xml.xmlreadersettings.maxcharactersindocument
  https://pillow.readthedocs.io/en/stable/reference/Image.html (Image.MAX_IMAGE_PIXELS, DecompressionBombWarning / DecompressionBombError)
  https://github.com/python-pillow/Pillow/blob/main/src/PIL/Image.py (MAX_IMAGE_PIXELS = 1024*1024*1024 // 4 // 3 = 89,478,485; _decompression_bomb_check warns above it and raises DecompressionBombError only above 2 * MAX_IMAGE_PIXELS)
  https://nvd.nist.gov/vuln/detail/CVE-2026-21441 (urllib3 >= 1.22, < 2.6.3 decompressed redirect response bodies regardless of read limits; fixed in 2.6.3, January 2026)
  https://github.com/dotnet/runtime/blob/main/src/libraries/System.IO.Compression/src/System/IO/Compression/ZipArchiveEntry.cs (GetDataDecompressor caps an entry's inflated output at its declared uncompressed size; same in release/6.0)
  Ratios measured locally: 1 GiB of zeros compresses with gzip -9 to 1,042,069 bytes (about 1030:1). All snippets except C# were run against that file.
  PNG figure measured locally: the zlib -9 stream for a 100,000 x 100,000 1-bit greyscale image of zeros (100,000 rows of filter byte + 12,500 bytes) is 1,215,047 bytes; an RGBA image of the same size cannot compress below about 39 MB.
-->
# CWE-409
order: 48
name: Improper Handling of Highly Compressed Data (Data Amplification)
short: Decompression Bomb
category: Info & Resources

## Summary
Compression works by describing repetition: instead of a million zeros, the file says "zero, repeated a million times". That is wonderful for bandwidth and terrible for a server that limits what it *receives* but not what it *unpacks*. A **decompression bomb** is a small compressed input that expands into something enormous. With plain gzip or ZIP (DEFLATE) the ratio tops out at about 1,032 to 1, so 1 MB of upload becomes about 1 GB in memory or on disk. Cleverer constructions go much further: nested archives (the famous `42.zip`), or a ZIP whose entries overlap so that they all reuse the same compressed data, which in David Fifield's 2019 construction turns 46 MB into 4.5 petabytes.

The weakness is in code that trusts the *compressed* size to bound the work. The typical shapes are: a request body sent with `Content-Encoding: gzip` and decompressed in one call after a 1 MB upload limit was checked; an archive upload (ZIP, `.tar.gz`, but also `.docx`, `.xlsx`, `.jar` and `.apk`, which are ZIP files) extracted entry by entry; and an image whose file is small but whose pixels are not (a 100,000 × 100,000 one-bit PNG of a single colour is about 1.2 MB, and a decoder that expands it to 4 bytes per pixel needs 40 GB). Checks that read the *declared* sizes from archive headers can't be relied on by themselves, because the attacker wrote those headers.

It isn't only servers. Many HTTP clients decompress responses automatically, so a client that downloads from a URL it doesn't control (a webhook, a feed reader, a crawler) is the one that unpacks the bomb.

## Impact
Mostly denial of service: one request can exhaust a worker's memory, block an event loop or a thread for seconds, or fill the disk so that logging, the database and everything else on the machine fail with it. Because the attacker sends very little, ordinary bandwidth limits and request-size limits do nothing to slow them down.

Real cases are steady and recent. In December 2025, urllib3, the HTTP library under `requests` and much of the Python world, fixed CVE-2025-66471. Its streaming API was used precisely to read large responses a little at a time, but when a response was compressed it could decompress far more than the caller asked for in a single step, so a malicious server could exhaust a client's memory and CPU with a small reply. Every version from 1.0 up to 2.5.0 was affected. The same release added a limit on how many `Content-Encoding` layers a response may stack (CVE-2025-66418). Earlier in 2025, PeerTube fixed CVE-2025-32949: its user-import feature, enabled by default, extracted uploaded ZIP archives with a library that has no zip-bomb protection, so any registered user could fill the server's disk.

## Prevention
- Limit the **decompressed** size, separately from the upload size, and enforce it while decompressing: read through a counting or limiting stream (`io.LimitReader`, `max_length`, `maxOutputLength`, `readNBytes`) and stop as soon as the limit is passed. Never decompress everything first and measure afterwards.
- For archives, count the bytes you actually write, not the sizes in the headers, and also limit the number of entries and the total across all entries. Refuse nested archives unless you really need them, and then limit the depth.
- Check image dimensions before decoding (most libraries can read just the header) and refuse anything larger than the feature needs; in Python, Pillow's `Image.MAX_IMAGE_PIXELS` check helps, but by default it only warns above about 89 million pixels and raises an error above twice that (about 179 million), so set your own limit for what the feature needs and never set it to `None`.
- Don't accept `Content-Encoding` on request bodies unless an endpoint needs it, and keep HTTP client libraries patched; urllib3 2.6.3 or later, for example, which also stops it inflating the bodies of redirect responses it doesn't need (CVE-2026-21441).
- Do the unpacking where a failure is cheap: a background job or container with its own memory, disk and time limits, rather than the web process that serves everyone else.

## Quiz
Q: An API sets a 1 MB request size limit and then gunzips the body in one call. Why doesn't the limit protect it?
- [ ] Because gzip bodies don't count towards the request size
- [x] The limit applies to the compressed bytes; 1 MB of gzip can expand to about 1 GB, and that is what the server holds in memory
- [ ] Because attackers can lie in the `Content-Length` header
- [ ] It does protect it, since gzip can only compress by a factor of about two
> The request limit counts what arrives on the wire, and that is all it counts. Highly repetitive data compresses at up to about 1,000 to 1 with DEFLATE, so the decompressed body needs its own limit, enforced while decompressing. A false `Content-Length` doesn't get past a server that counts the bytes it reads.

Q: Code extracting an uploaded ZIP checks each entry's size from the archive header before writing it. What's wrong with that?
- [ ] Nothing, the header size is checked by the ZIP library
- [x] The attacker writes the header, so the size can be wrong or missing; the code must count the bytes it actually writes and limit the total and the number of entries
- [ ] Header sizes are always in kilobytes, not bytes
> The declared size is just data in a file the attacker built. Some libraries notice a mismatch, but often only after the entry has been fully inflated, and a size can also be absent (Java's `getSize()` returns `-1`). Even honest sizes don't limit the total: a thousand entries just under the per-file limit pass every per-file check.

Q: Which of these is also a decompression bomb risk?
- [ ] A form that accepts a 2 KB JSON body without compression
- [x] An image upload that accepts small PNG files but decodes them without checking the width and height first
- [ ] A server that sends gzip-compressed responses to browsers
> A PNG's pixel data is compressed with DEFLATE, so a small file can describe a gigantic image of one colour, and decoding it allocates width × height × bytes per pixel. Read the dimensions from the header and refuse oversized images before decoding. Compressing your own responses is safe; the risk is in decompressing data someone else made.

Q: What did the urllib3 fix for CVE-2025-66471 change?
- [ ] It turned off gzip support in urllib3
- [ ] It added a 1 MB limit to every response
- [x] Its streaming reads stop decompressing once they have produced the amount the caller asked for, instead of inflating a whole compressed chunk at once
> Applications streamed responses with `read(amt)` or `stream()` precisely so they would never hold a whole large response in memory. Before 2.6.0, a small, highly compressed chunk could still be fully inflated in one step. The fix keeps the promise the API makes: never decompress more than was requested. Your own code should keep the same promise.
