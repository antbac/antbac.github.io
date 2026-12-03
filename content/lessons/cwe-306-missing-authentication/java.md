# CWE-306
applicability: native
context: Spring Security 6

## Vulnerable
```java
@Bean
SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/admin/**").authenticated()
>>>             .anyRequest().permitAll());                   // everything else is open
    return http.build();
}

@PostMapping("/internal/reset-config")
public void resetConfig() { config.resetToDefaults(); }
```

## Secure
```java
@Bean
SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/login", "/health", "/css/**").permitAll()
            .requestMatchers("/internal/**", "/admin/**").hasRole("ADMIN")
+++             .anyRequest().authenticated());               // deny by default
    return http.build();
}
```

## Why
Security was configured as "allow unless listed". The new `/internal/reset-config` endpoint isn't listed, so it requires no login at all.

## Fix
Flip the default: list public paths explicitly and require authentication for everything else, so new endpoints are protected automatically.
