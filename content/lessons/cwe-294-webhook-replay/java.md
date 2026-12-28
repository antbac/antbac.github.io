# CWE-294
applicability: native
context: Spring MVC + JdbcTemplate (Signatures.valid checks an HMAC over id and body)

## Vulnerable
```java
>>> private final Set<String> seen = ConcurrentHashMap.newKeySet();

@Transactional
@PostMapping("/hooks/payments")
public ResponseEntity<Void> paymentHook(@RequestHeader("webhook-id") String id,
        @RequestHeader("webhook-signature") String signature,
        @RequestBody byte[] body) throws IOException {
    if (!Signatures.valid(id, body, signature)) return ResponseEntity.status(401).build();
    TopUp t = mapper.readValue(body, TopUp.class);
>>>     if (!seen.add(id)) return ResponseEntity.noContent().build();
    jdbc.update("UPDATE wallets SET balance = balance + ? WHERE id = ?", t.amount(), t.wallet());
    return ResponseEntity.noContent().build();
}
```

## Secure
```java
@Transactional
@PostMapping("/hooks/payments")
public ResponseEntity<Void> paymentHook(@RequestHeader("webhook-id") String id,
        @RequestHeader("webhook-signature") String signature,
        @RequestBody byte[] body) throws IOException {
    if (!Signatures.valid(id, body, signature)) return ResponseEntity.status(401).build();
    TopUp t = mapper.readValue(body, TopUp.class);
+++     int added = jdbc.update(
+++         "INSERT INTO webhook_events (id) VALUES (?) ON CONFLICT (id) DO NOTHING", id);
+++     if (added == 0) return ResponseEntity.noContent().build();
    jdbc.update("UPDATE wallets SET balance = balance + ? WHERE id = ?", t.amount(), t.wallet());
    return ResponseEntity.noContent().build();
}
```

## Why
The list of processed IDs lives in the memory of one process. After a restart or a deployment it is empty, and every captured message works once more. With three servers behind a load balancer there are three lists, so the same message can count up to three times. It also fails the other way: if the database update throws, the ID is already in the set, and the provider's honest retry is ignored.

## Fix
The IDs move to a table that all servers share and that survives restarts. The primary key lets exactly one `INSERT` succeed (`ON CONFLICT` is PostgreSQL syntax). `@Transactional` ties it to the wallet update: if the update fails with a runtime exception, the ID is rolled back too and the retry gets its chance. This provider signs no timestamp, so keep the rows: once an ID is deleted, its message can be replayed.
