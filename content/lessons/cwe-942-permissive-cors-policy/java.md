# CWE-942
applicability: native
context: Spring Boot 3 + Spring Security

## Vulnerable
```java
@Bean
CorsConfigurationSource corsConfigurationSource() {
    CorsConfiguration config = new CorsConfiguration();
>>>     config.addAllowedOriginPattern("*");
    config.setAllowCredentials(true);
    config.setAllowedMethods(List.of("GET", "POST"));

    UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
    source.registerCorsConfiguration("/api/**", config);
    return source;
}
```

## Secure
```java
@Bean
CorsConfigurationSource corsConfigurationSource() {
    CorsConfiguration config = new CorsConfiguration();
+++     config.setAllowedOrigins(List.of("https://app.example.com"));
    config.setAllowCredentials(true);
    config.setAllowedMethods(List.of("GET", "POST"));

    UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
    source.registerCorsConfiguration("/api/**", config);
    return source;
}
```

## Why
Spring refuses `setAllowedOrigins(List.of("*"))` with credentials, so developers switch to the pattern `"*"`, which Spring accepts and answers by echoing the request's origin. Every website can now read `/api/**` responses with the user's session.

## Fix
`setAllowedOrigins` with exact origins makes Spring answer with CORS headers only for those origins; requests from anywhere else get no `Access-Control-Allow-Origin`, so the browser hides the response.
