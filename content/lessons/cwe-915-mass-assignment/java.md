# CWE-915
applicability: native
context: Spring Boot, Spring Data JPA

## Vulnerable
```java
@PutMapping("/api/me")
public UserAccount updateProfile(@AuthenticationPrincipal AppUser me,
>>>                                  @RequestBody UserAccount input) {
>>>     input.setId(me.getId());
>>>     return users.save(input);          // JPA entity bound straight from JSON
}

@Entity
class UserAccount {
    @Id Long id;
    String displayName, bio;
    String role;                           // "USER" or "ADMIN"
    boolean emailVerified;
    // getters and setters omitted
}
```

## Secure
```java
+++ public record ProfileUpdate(@Size(max = 50) String displayName,
+++                             @Size(max = 500) String bio) { }

@PutMapping("/api/me")
public ProfileView updateProfile(@AuthenticationPrincipal AppUser me,
+++                                  @Valid @RequestBody ProfileUpdate input) {
+++     UserAccount user = users.findById(me.getId()).orElseThrow();
+++     user.setDisplayName(input.displayName());
+++     user.setBio(input.bio());
    return ProfileView.of(users.save(user));
}
```

## Why
Jackson fills *every* property of the `UserAccount` entity it finds in the JSON, so `{"displayName": "Ann", "role": "ADMIN", "emailVerified": true}` is saved as-is. Because the whole entity is replaced, fields the client leaves out are reset too.

## Fix
The request binds to a `ProfileUpdate` record that only has the two editable fields, so `role` has nowhere to land. The entity is loaded from the database and only those two fields are copied onto it. Adding `spring.jackson.deserialization.fail-on-unknown-properties=true` makes extra fields fail with a 400 instead of being dropped silently.
