# CWE-362
applicability: native
context: Spring Data JPA promotion usage limit

## Vulnerable
```java
@Transactional
public Order applyPromotion(long orderId, String promoCode) {
    Order order = orders.findById(orderId).orElseThrow();
    Promotion promo = promotions.findByCode(promoCode).orElseThrow();
>>>     if (promo.getUses() >= promo.getMaxUses()) {
        throw new PromotionExhaustedException(promoCode);
    }
>>>     promo.setUses(promo.getUses() + 1);
    order.applyDiscount(promo.getPercent());
    return order;
}
```

## Secure
```java
public interface PromotionRepository extends JpaRepository<Promotion, Long> {
    @Modifying
+++     @Query("UPDATE Promotion p SET p.uses = p.uses + 1 " +
+++            "WHERE p.code = :code AND p.uses < p.maxUses")
+++     int claimUse(@Param("code") String code);
}

@Transactional
public Order applyPromotion(long orderId, String promoCode) {
    Order order = orders.findById(orderId).orElseThrow();
+++     if (promotions.claimUse(promoCode) != 1) {
        throw new PromotionExhaustedException(promoCode);
    }
    Promotion promo = promotions.findByCode(promoCode).orElseThrow();
    order.applyDiscount(promo.getPercent());
    return order;
}
```

## Why
`@Transactional` doesn't make this safe: at the database's default isolation level (`READ COMMITTED` in PostgreSQL, `REPEATABLE READ` in MySQL InnoDB; neither helps here), parallel transactions all load `uses = 99` for a promotion limited to 100, all pass the check, and each writes `uses = 100`. Dozens of orders get the discount and the counter shows the limit was respected. This is the pattern behind Sylius's CVE-2026-31824.

## Fix
The bulk `UPDATE … WHERE p.uses < p.maxUses` checks and increments in one statement, and the returned row count says whether this transaction won a use. Adding a JPA `@Version` field to `Promotion` (optimistic locking) is another valid fix; the losing transactions then fail with an `OptimisticLockException` and can be retried.
