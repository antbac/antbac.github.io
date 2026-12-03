# CWE-770
applicability: native
context: Spring Data paging

## Vulnerable
```java
@GetMapping("/api/items")
public List<Item> list(@RequestParam(defaultValue = "0") int page,
                       @RequestParam(defaultValue = "50") int size) {
>>>     return items.findAll(PageRequest.of(page, size)).getContent();
}
```

## Secure
```java
private static final int MAX_PAGE_SIZE = 100;

@GetMapping("/api/items")
public List<Item> list(@RequestParam(defaultValue = "0") int page,
                       @RequestParam(defaultValue = "50") int size) {
+++     int safeSize = Math.clamp(size, 1, MAX_PAGE_SIZE);   // Java 21+
+++     int safePage = Math.max(page, 0);
    return items.findAll(PageRequest.of(safePage, safeSize, Sort.by("id"))).getContent();
}
// Add rate limiting (e.g. Bucket4j or your API gateway) and request-size limits.
```

## Why
`?size=50000000` asks the database and JVM to materialize millions of rows at once — easy memory exhaustion.

## Fix
Clamp page sizes, paginate with a stable sort, and rate-limit clients.
