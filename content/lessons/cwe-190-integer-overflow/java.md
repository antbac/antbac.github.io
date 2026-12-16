# CWE-190
applicability: native
context: Spring Boot

## Vulnerable
```java
@PostMapping("/orders")
public Receipt order(@RequestBody OrderRequest req, @AuthenticationPrincipal Account acct) {
    Product p = products.findById(req.productId()).orElseThrow();
    if (req.quantity() <= 0) {
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
    }
>>>     int totalCents = p.getPriceCents() * req.quantity();
    if (acct.getBalanceCents() < totalCents) {
        throw new ResponseStatusException(HttpStatus.PAYMENT_REQUIRED);
    }
    acct.debit(totalCents);
    return orders.place(acct, p, req.quantity(), totalCents);
}
```

## Secure
```java
private static final int MAX_QUANTITY = 1_000;

@PostMapping("/orders")
public Receipt order(@RequestBody OrderRequest req, @AuthenticationPrincipal Account acct) {
    Product p = products.findById(req.productId()).orElseThrow();
+++     if (req.quantity() < 1 || req.quantity() > MAX_QUANTITY) {
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
    }
+++     long totalCents = Math.multiplyExact((long) p.getPriceCents(), req.quantity());
    if (acct.getBalanceCents() < totalCents) {
        throw new ResponseStatusException(HttpStatus.PAYMENT_REQUIRED);
    }
    acct.debit(totalCents);
    return orders.place(acct, p, req.quantity(), totalCents);
}
```

## Why
`int` multiplication wraps silently. With a price of 49,999 cents, `quantity = 85900` gives −53,196 instead of 4,294,914,100, so the balance check passes and `debit(-53196)` credits the attacker $531.96.

## Fix
The quantity has a business limit, and the total is computed as a `long` with `Math.multiplyExact`, which throws `ArithmeticException` instead of wrapping. Together they guarantee the total is the real price; the balance and `debit` use `long` cents as well.
