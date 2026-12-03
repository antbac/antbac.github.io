# CWE-476
applicability: native
context: Spring Data

## Vulnerable
```java
@GetMapping("/users/{username}/city")
public String city(@PathVariable String username) {
    User user = userRepository.findByUsername(username);    // null when not found
>>>     return user.getAddress().getCity();
}
```

## Secure
```java
// Repository: Optional<User> findByUsername(String username);

@GetMapping("/users/{username}/city")
public String city(@PathVariable String username) {
+++     return userRepository.findByUsername(username)
+++             .map(User::getAddress)
+++             .map(Address::getCity)
+++             .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
}
```

## Why
Unknown usernames return `null`, and `user.getAddress()` throws `NullPointerException`. Attackers can trigger 500 errors at will; in non-web code (batch jobs, consumers) an NPE often stops processing entirely.

## Fix
Model absence explicitly with `Optional` and translate it into a 404. Static analysis (`@Nullable`/`@NonNull` with NullAway or SpotBugs) catches the rest.
