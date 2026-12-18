# CWE-1385
applicability: native
context: Spring Boot 3 WebSocket

## Vulnerable
```java
@Configuration
@EnableWebSocket
class WebSocketConfig implements WebSocketConfigurer {
    private final LiveOrdersHandler handler;

    WebSocketConfig(LiveOrdersHandler handler) { this.handler = handler; }

    @Override
    public void registerWebSocketHandlers(WebSocketHandlerRegistry registry) {
        registry.addHandler(handler, "/ws/orders")
>>>                 .setAllowedOriginPatterns("*");
    }
}
```

## Secure
```java
@Configuration
@EnableWebSocket
class WebSocketConfig implements WebSocketConfigurer {
    private final LiveOrdersHandler handler;

    WebSocketConfig(LiveOrdersHandler handler) { this.handler = handler; }

    @Override
    public void registerWebSocketHandlers(WebSocketHandlerRegistry registry) {
        registry.addHandler(handler, "/ws/orders")
+++                 .setAllowedOrigins("https://shop.example.com");
    }
}
```

## Why
Spring only accepts same-origin handshakes by default. When the front end moved to its own domain, the 403s were "fixed" with the pattern `"*"`, which accepts every origin, so any website can open `/ws/orders` with the user's session and read their live orders.

## Fix
`setAllowedOrigins` with the front end's exact origin makes Spring reject handshakes from any other origin with `403`, while the real front end keeps working.
