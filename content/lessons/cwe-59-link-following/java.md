# CWE-59
applicability: native
context: Spring MVC + java.nio.file, serving files from a project's Git checkout

## Vulnerable
```java
private static final Path WORKSPACES = Path.of("/srv/workspaces");

@GetMapping("/projects/{id}/raw")
public ResponseEntity<Resource> raw(@PathVariable long id, @RequestParam String path) {
    Project project = projects.requireMember(id);
    Path root = WORKSPACES.resolve(Long.toString(project.getId()));
    Path file = root.resolve(path).normalize();
>>>     if (!file.startsWith(root) || !Files.isRegularFile(file)) {
        return ResponseEntity.notFound().build();
    }
    return ResponseEntity.ok(new FileSystemResource(file));
}
```

## Secure
```java
private static final Path WORKSPACES = Path.of("/srv/workspaces");

@GetMapping("/projects/{id}/raw")
public ResponseEntity<Resource> raw(@PathVariable long id, @RequestParam String path) throws IOException {
    Project project = projects.requireMember(id);
    Path root = WORKSPACES.resolve(Long.toString(project.getId())).toRealPath();
    Path file;
    try {
+++         file = root.resolve(path).toRealPath(); // follows every symlink
    } catch (NoSuchFileException e) {
        return ResponseEntity.notFound().build();
    }
+++     if (!file.startsWith(root) || !Files.isRegularFile(file)) {
        return ResponseEntity.notFound().build();
    }
    return ResponseEntity.ok(new FileSystemResource(file));
}
```

## Why
`normalize()` only removes `.` and `..` from the text, and `Files.isRegularFile` follows links, so a committed symlink `docs/readme.md -> /etc/passwd` passes both checks. `startsWith(root)` is comparing the name the user typed, not the file that will be opened.

## Fix
`toRealPath()` asks the file system to resolve every symlink and fails for a missing file. Comparing the real path with the real workspace path (`Path.startsWith` compares whole components) checks where the bytes will actually come from.
