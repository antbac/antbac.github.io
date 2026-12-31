# CWE-307
applicability: native
context: Spring MVC (limiter.tryAcquire(key, max, window) counts in Redis, atomically)

## Vulnerable
```java
@PostMapping("/login")
public ResponseEntity<Void> login(@RequestBody LoginForm form, HttpServletRequest request) {
>>>     String ip = request.getHeader("X-Forwarded-For");
>>>     if (!limiter.tryAcquire("login:" + ip, 10, Duration.ofMinutes(15))) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).build();
    }
    User user = users.verifyPassword(form.email(), form.password());
    if (user == null) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    }
    sessions.start(request, user);
    return ResponseEntity.noContent().build();
}
```

## Secure
```java
@PostMapping("/login")
public ResponseEntity<Void> login(@RequestBody LoginForm form, HttpServletRequest request) {
+++     String email = form.email().strip().toLowerCase(Locale.ROOT);
+++     if (!limiter.tryAcquire("login-ip:" + request.getRemoteAddr(), 100, Duration.ofMinutes(15))
+++             || !limiter.tryAcquire("login:" + email, 10, Duration.ofMinutes(15))) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).build();
    }
+++     User user = users.verifyPassword(email, form.password());
    if (user == null) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    }
    sessions.start(request, user);
    return ResponseEntity.noContent().build();
}
```

## Why
The limiter works, but the attacker chooses what it counts. `X-Forwarded-For` is an ordinary request header, so a script can send a different made-up address with every guess, and each one starts at zero. Even with real addresses, somebody who rents a few thousand of them gets 10 guesses from each.

## Fix
The main counter now follows the account under attack, which is the same whatever address the guess comes from. The email is normalised first, and the same value is used for the lookup; otherwise `alice@…` and `Alice@…` could be one account with two counters. The looser limit per address slows down someone who tries one password on many accounts. `getRemoteAddr()` is the address of the direct connection, so behind a load balancer, configure the server to accept forwarded addresses from that proxy only. The limit lasts 15 minutes, so nobody can lock a customer out for good with a single burst. It still allows 960 guesses a day: acceptable for a decent password, so refuse common ones at sign-up, but far too many for a six-digit code.
