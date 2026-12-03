# CWE-22
applicability: native
context: Spring MVC + java.nio.file

## Vulnerable
```java
private static final Path BASE = Path.of("/srv/app/files");

@GetMapping("/download")
public ResponseEntity<Resource> download(@RequestParam String file) {
>>>     Path path = BASE.resolve(file);
    return ResponseEntity.ok(new FileSystemResource(path));
}
```

## Secure
```java
private static final Path BASE = Path.of("/srv/app/files").toAbsolutePath().normalize();

@GetMapping("/download")
public ResponseEntity<Resource> download(@RequestParam String file) {
+++     Path path = BASE.resolve(file).normalize();
+++     if (!path.startsWith(BASE) || !Files.isRegularFile(path)) {
+++         return ResponseEntity.notFound().build();
+++     }
    return ResponseEntity.ok(new FileSystemResource(path));
}
```

## Why
`?file=../../etc/passwd` escapes the base directory, and `resolve` returns the argument unchanged if it's absolute (`?file=/etc/passwd`).

## Fix
`normalize()` removes `..` segments; `Path.startsWith` compares whole path components, so the check can't be fooled by `/srv/app/files-old`. Use `toRealPath()` too if symlinks may exist inside `BASE`.
