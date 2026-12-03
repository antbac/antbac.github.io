# CWE-200
applicability: native
context: Spring MVC + JPA

## Vulnerable
```java
@Entity
public class User {
    @Id Long id;
    String name;
    String email;
    String passwordHash;
    String mfaSecret;
}

@GetMapping("/api/me")
public User me(Authentication auth) {
>>>     return users.findByUsername(auth.getName()).orElseThrow();   // serializes every field
}
```

## Secure
```java
public record UserView(Long id, String name, String email) {
    static UserView of(User u) { return new UserView(u.id, u.name, u.email); }
}

@GetMapping("/api/me")
public UserView me(Authentication auth) {
+++     return UserView.of(users.findByUsername(auth.getName()).orElseThrow());
}
// application.properties: server.error.include-stacktrace=never
```

## Why
Jackson serializes every getter/field of the entity, so the password hash and MFA secret go to the client. Adding a field to the entity later silently adds it to the API.

## Fix
Return dedicated response records (DTOs) listing exactly the fields to expose, and keep stack traces out of error responses.
