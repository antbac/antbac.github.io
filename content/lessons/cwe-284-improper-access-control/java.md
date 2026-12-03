# CWE-284
applicability: native
context: Spring Boot Actuator

## Vulnerable
```java
@Bean
SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
>>>             .requestMatchers("/actuator/**").permitAll()
            .anyRequest().authenticated());
    return http.build();
}
// application.properties: management.endpoints.web.exposure.include=*
```

## Secure
```java
@Bean
SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
+++             .requestMatchers(EndpointRequest.to(HealthEndpoint.class)).permitAll()
+++             .requestMatchers(EndpointRequest.toAnyEndpoint()).hasRole("OPS")
            .anyRequest().authenticated());
    return http.build();
}
// application.properties: management.endpoints.web.exposure.include=health,info
```

## Why
Exposing all Actuator endpoints publicly hands out `/actuator/env` (configuration, sometimes secrets), `/actuator/heapdump` (memory with passwords and tokens) and more.

## Fix
Expose only what you need and require a role for every management endpoint except health.
