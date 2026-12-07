# CWE-916
applicability: native
context: Spring Boot 3 + Spring Security 6

## Vulnerable
```java
@Service
public class AccountService {
    private final UserRepository users;

    public void register(String email, String password) throws NoSuchAlgorithmException {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(salt);
>>>         byte[] hash = md.digest(password.getBytes(StandardCharsets.UTF_8));
        users.save(new User(email, salt, hash));
    }
}
```

## Secure
```java
@Configuration
class PasswordConfig {
    @Bean
    PasswordEncoder passwordEncoder() {
+++         return Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    }
}

@Service
public class AccountService {
    private final UserRepository users;
    private final PasswordEncoder encoder;

    public void register(String email, String password) {
+++         users.save(new User(email, encoder.encode(password)));
    }
}
```

## Why
One round of salted SHA-256 is still a fast hash. An attacker with the table runs a GPU cracker against each salt and recovers weak and medium passwords in hours; the per-user salt only stops them from cracking everyone at once.

## Fix
Spring Security's `PasswordEncoder` does salting, encoding and constant-time `matches()` for you. `Argon2PasswordEncoder` (it needs Bouncy Castle on the classpath) is memory-hard; `BCryptPasswordEncoder` is a fine alternative. Wrapping it in a `DelegatingPasswordEncoder` lets you migrate old hashes later.
