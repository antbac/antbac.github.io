# CWE-20
applicability: native
context: Spring MVC + Bean Validation

## Vulnerable
```java
public record AddToCart(long productId, int quantity) {}

@PostMapping("/cart")
public Cart add(@RequestBody AddToCart req, Authentication auth) {
    Product p = products.findById(req.productId()).orElseThrow();
>>>     return carts.add(auth.getName(), p, req.quantity(), p.getPrice() * req.quantity());
}
```

## Secure
```java
public record AddToCart(
        @Positive long productId,
+++         @Min(1) @Max(100) int quantity) {}

@PostMapping("/cart")
+++ public Cart add(@Valid @RequestBody AddToCart req, Authentication auth) {
    Product p = products.findById(req.productId())
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    return carts.add(auth.getName(), p, req.quantity(), p.getPrice() * req.quantity());
}
```

## Why
Nothing stops `{"quantity": -10}`, which produces a negative line total that cancels out the rest of the cart, or `2000000000`, which can overflow `int` arithmetic downstream and wrap round to a negative number.

## Fix
Declare constraints with Bean Validation and trigger them with `@Valid`; Spring returns 400 automatically when they fail.
