# CWE-352
applicability: native
context: Spring Security 6

## Vulnerable
```java
@Bean
SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
>>>         .csrf(csrf -> csrf.disable())
        .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
        .formLogin(Customizer.withDefaults());
    return http.build();
}
```

## Secure
```java
@Bean
SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
+++         .csrf(Customizer.withDefaults())   // on by default: token required for POST/PUT/PATCH/DELETE
        .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
        .formLogin(Customizer.withDefaults());
    return http.build();
}

// Thymeleaf forms get the hidden _csrf field automatically.
// application.properties:  server.servlet.session.cookie.same-site=lax
```

## Why
Disabling CSRF protection is a common "fix" when forms start failing with 403. With cookie-based sessions, any website can now submit forms to your app as the logged-in user.

## Fix
Keep Spring Security's CSRF protection on (it's the default) and include the token in forms or as a header for JavaScript clients. Only stateless APIs that don't use cookies for auth can safely disable it.
