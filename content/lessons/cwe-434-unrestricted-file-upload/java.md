# CWE-434
applicability: native
context: Spring MVC MultipartFile

## Vulnerable
```java
@PostMapping("/avatar")
public String upload(@RequestParam("avatar") MultipartFile file) throws IOException {
>>>     Path target = Path.of("src/main/resources/static/uploads", file.getOriginalFilename());
    file.transferTo(target);
    return "uploaded";
}
```

## Secure
```java
private static final Path UPLOAD_DIR = Path.of("/srv/app/uploads");   // outside static resources
private static final Map<String, byte[]> SIGNATURES = Map.of(
        "png", new byte[] {(byte) 0x89, 'P', 'N', 'G'},
        "jpg", new byte[] {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF});

@PostMapping("/avatar")
public String upload(@RequestParam("avatar") MultipartFile file) throws IOException {
+++     String ext = StringUtils.getFilenameExtension(file.getOriginalFilename());
+++     ext = ext == null ? "" : ext.toLowerCase(Locale.ROOT);
+++     byte[] magic = SIGNATURES.get(ext);
+++     byte[] head = Arrays.copyOf(file.getBytes(), 4);
+++     if (magic == null || !Arrays.equals(Arrays.copyOf(head, magic.length), magic)) {
+++         throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
+++     }
+++     file.transferTo(UPLOAD_DIR.resolve(UUID.randomUUID() + "." + ext));
    return "uploaded";
}
// application.properties: spring.servlet.multipart.max-file-size=2MB
```

## Why
The user picks the filename and extension. `.html`/`.svg` files served from your domain enable stored XSS; on servlet containers that execute `.jsp`, an upload into a served directory can mean code execution. The raw name also allows `../` traversal.

## Fix
Allow-list extensions, check magic bytes, cap the size, generate the name server-side and store outside anything the server serves or executes.
