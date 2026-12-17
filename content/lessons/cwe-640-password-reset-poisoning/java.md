# CWE-640
applicability: native
context: Spring MVC

## Vulnerable
```java
@PostMapping("/forgot-password")
public String forgotPassword(@RequestParam String email) {
    users.findByEmail(email).ifPresent(user -> {
        String token = resetTokens.issue(user); // SecureRandom, single-use, 30 min
>>>         String link = ServletUriComponentsBuilder.fromCurrentContextPath()
                .path("/reset").queryParam("token", token).toUriString();
        mail.send(user.getEmail(), "Reset your password", "Open " + link + " to choose a new password.");
    });
    return "forgot-sent"; // same page whether or not the account exists
}
```

## Secure
```java
@Value("${app.public-base-url}") // https://shop.example
private String publicBaseUrl;

@PostMapping("/forgot-password")
public String forgotPassword(@RequestParam String email) {
    users.findByEmail(email).ifPresent(user -> {
        String token = resetTokens.issue(user); // SecureRandom, single-use, 30 min
+++         String link = UriComponentsBuilder.fromUriString(publicBaseUrl)
                .path("/reset").queryParam("token", token).toUriString();
        mail.send(user.getEmail(), "Reset your password", "Open " + link + " to choose a new password.");
    });
    return "forgot-sent"; // same page whether or not the account exists
}
```

## Why
`fromCurrentContextPath()` copies the scheme and host of the current request, which come from the client's `Host` header (and from `X-Forwarded-Host` when a `ForwardedHeaderFilter` is active). A forged header turns the reset email into a delivery service for the attacker.

## Fix
The base URL comes from application configuration, so the link always points at the real site, whatever headers the request carried. The rest of the builder chain is unchanged.
