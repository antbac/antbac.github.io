# CWE-524
applicability: native
context: Spring Cache (@Cacheable) + Spring Data

## Vulnerable
```java
@Service
public class OrderService {
>>>     @Cacheable("recent-orders")
>>>     public List<Order> recentOrders(int page) {
        long userId = currentUser.id();
        return orders.findByCustomerId(userId, PageRequest.of(page, 20)).getContent();
    }
}

@GetMapping("/api/orders")
public List<Order> list(@RequestParam(defaultValue = "0") int page) {
    return orderService.recentOrders(page);
}
```

## Secure
```java
@Service
public class OrderService {
    @Cacheable("recent-orders")
+++     public List<Order> recentOrders(long userId, int page) {
        return orders.findByCustomerId(userId, PageRequest.of(page, 20)).getContent();
    }
}

@GetMapping("/api/orders")
public ResponseEntity<List<Order>> list(@RequestParam(defaultValue = "0") int page) {
    return ResponseEntity.ok()
+++             .header("Cache-Control", "private, no-store")
+++             .body(orderService.recentOrders(currentUser.id(), page));
}
```

## Why
By default, Spring builds the cache key from the method's parameters, and the only parameter is `page`. The user is looked up *inside* the method, where the cache can't see it. So page 0 has a single entry for the whole shop, and everyone gets the orders of whoever asked first.

## Fix
The user ID is now a parameter, so it becomes part of the key, together with the page. It still comes from the login and not from the request. A good rule for any cached method: everything the result depends on must be in its parameter list. The header does the same job for caches outside the application.
