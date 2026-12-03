# CWE-862
applicability: native
context: Spring Security method security

## Vulnerable
```java
@RestController
@RequestMapping("/api/users")
public class UserAdminController {

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteUser(@PathVariable long id) {
>>>         userRepository.deleteById(id);
        return ResponseEntity.noContent().build();
    }
}
```

## Secure
```java
@Configuration
@EnableMethodSecurity
class MethodSecurityConfig {}

@RestController
@RequestMapping("/api/users")
public class UserAdminController {

    @DeleteMapping("/{id}")
+++     @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Void> deleteUser(@PathVariable long id) {
        userRepository.deleteById(id);
        return ResponseEntity.noContent().build();
    }
}
```

## Why
The app requires login globally, but any authenticated user can call `DELETE /api/users/1`. Nothing checks the caller's role.

## Fix
`@PreAuthorize` enforces the permission right at the method. Alternatively, protect URL patterns in the `SecurityFilterChain` with `.hasRole("ADMIN")`.
