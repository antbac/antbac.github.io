# CWE-639
applicability: native
context: Spring Data JPA

## Vulnerable
```java
@GetMapping("/invoices/{id}")
public Invoice get(@PathVariable long id) {
>>>     return invoices.findById(id)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
}
```

## Secure
```java
// Repository: Optional<Invoice> findByIdAndOwner(long id, String owner);

@GetMapping("/invoices/{id}")
public Invoice get(@PathVariable long id, Authentication auth) {
+++     return invoices.findByIdAndOwner(id, auth.getName())
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
}
```

## Why
Authenticated users can enumerate `/invoices/1`, `/invoices/2`, ... and read everyone's invoices.

## Fix
Scope the query by the current user so other users' records simply don't exist from their point of view.
