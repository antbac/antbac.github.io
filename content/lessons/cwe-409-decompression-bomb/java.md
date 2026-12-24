# CWE-409
applicability: native
context: Spring Boot, ZIP theme upload

## Vulnerable
```java
@PostMapping("/themes")
public ResponseEntity<Void> uploadTheme(@RequestParam("file") MultipartFile file) throws IOException {
    Path dir = Files.createTempDirectory("theme");
    try (ZipInputStream zip = new ZipInputStream(file.getInputStream())) {
        for (ZipEntry e; (e = zip.getNextEntry()) != null; ) {
            Path target = dir.resolve(e.getName()).normalize();
            if (!target.startsWith(dir)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
            if (e.isDirectory()) continue;
>>>             if (e.getSize() > MAX_FILE) throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE);
            Files.createDirectories(target.getParent());
>>>             Files.copy(zip, target);
        }
    }
    themes.install(dir);
    return ResponseEntity.noContent().build();
}
```

## Secure
```java
private static final int MAX_ENTRIES = 1_000;
private static final long MAX_TOTAL = 50L * 1024 * 1024; // all files together, uncompressed

@PostMapping("/themes")
public ResponseEntity<Void> uploadTheme(@RequestParam("file") MultipartFile file) throws IOException {
    Path dir = Files.createTempDirectory("theme");
    long total = 0;
    int entries = 0;
    byte[] buf = new byte[8192];
    try (ZipInputStream zip = new ZipInputStream(file.getInputStream())) {
        for (ZipEntry e; (e = zip.getNextEntry()) != null; ) {
+++             if (++entries > MAX_ENTRIES) throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE);
            Path target = dir.resolve(e.getName()).normalize();
            if (!target.startsWith(dir)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
            if (e.isDirectory()) continue;
            Files.createDirectories(target.getParent());
            try (OutputStream out = Files.newOutputStream(target)) {
                for (int n; (n = zip.read(buf)) > 0; ) {
+++                     total += n;
+++                     if (total > MAX_TOTAL) throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE);
                    out.write(buf, 0, n);
                }
            }
        }
    }
    themes.install(dir);
    return ResponseEntity.noContent().build();
}
```

## Why
`getSize()` is whatever the archive says, and the attacker wrote the archive. It is `-1` when the sizes are stored after the data (as streamed ZIPs do), so the check never fires. `ZipInputStream` only notices a size that doesn't match once the entry has been fully inflated, and by then `Files.copy` has written it all to disk. There is also no limit on the number of entries or on the total: a thousand entries of exactly `MAX_FILE` each pass every check.

## Fix
The code counts the bytes it actually writes and stops as soon as the total for the whole archive passes `MAX_TOTAL`, whatever the headers claim. Limiting the number of entries also covers archives with millions of tiny files, which exhaust inodes and time rather than bytes. Delete the temporary directory when the upload is rejected.
