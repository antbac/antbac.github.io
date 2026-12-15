# CWE-117
applicability: native
context: Spring Boot 3 + SLF4J/Logback

## Vulnerable
```java
private static final Logger log = LoggerFactory.getLogger(PasswordResetController.class);

@PostMapping("/password-reset")
ResponseEntity<Void> requestReset(@RequestParam String email) {
>>>     log.info("Password reset requested for {}", email);
    resetService.sendLinkIfAccountExists(email);
    return ResponseEntity.accepted().build();
}
```

## Secure
```java
import org.apache.commons.text.StringEscapeUtils;

private static final Logger log = LoggerFactory.getLogger(PasswordResetController.class);

@PostMapping("/password-reset")
ResponseEntity<Void> requestReset(@RequestParam String email) {
+++     String safe = StringEscapeUtils.escapeJava(email.substring(0, Math.min(email.length(), 254)));
+++     log.info("Password reset requested for \"{}\"", safe);
    resetService.sendLinkIfAccountExists(email);
    return ResponseEntity.accepted().build();
}
```

## Why
The `{}` placeholder looks like a prepared statement but inserts the value unchanged. An `email` parameter containing `%0a` (a line feed) followed by a fake log line forges an entry, for example one that makes it look as if another user asked for the reset.

## Fix
`escapeJava` turns CR and LF into `\r` and `\n`, quotes and backslashes into `\"` and `\\`, and control and non-ASCII characters (ESC, `U+2028`) into `\uXXXX`, so the value stays on one line inside its quotes; the length is capped too. The structured alternative is Spring Boot's JSON output (`logging.structured.format.console`, Spring Boot 3.4+).
