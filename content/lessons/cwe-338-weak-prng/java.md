# CWE-338
applicability: native
context: Spring Boot email verification

## Vulnerable
```java
@Service
public class VerificationService {
>>>     private final Random random = new Random();
    private final CodeRepository codes;

    public String issueCode(long userId) {
>>>         String code = String.format("%06d", random.nextInt(1_000_000));
        codes.save(new VerificationCode(userId, code, Instant.now().plus(Duration.ofMinutes(10))));
        return code;
    }
}
```

## Secure
```java
@Service
public class VerificationService {
+++     private final SecureRandom random = new SecureRandom();
    private final CodeRepository codes;

    public String issueCode(long userId) {
+++         String code = String.format("%06d", random.nextInt(1_000_000));
        codes.save(new VerificationCode(userId, code, Instant.now().plus(Duration.ofMinutes(10))));
        return code;
    }
}
```

## Why
`java.util.Random` is a 48-bit linear congruential generator, and its Javadoc says it is not cryptographically secure. All users share this one instance, so an attacker who receives a few codes for their own account can recover its state and predict the codes being sent to everyone else.

## Fix
`SecureRandom` is a CSPRNG seeded by the JVM from the OS and is a drop-in replacement for `Random`. A 6-digit code is still only a million options, so also limit attempts per code and per account and let codes expire quickly.
