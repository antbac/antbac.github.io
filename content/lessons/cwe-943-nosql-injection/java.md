# CWE-943
applicability: native
context: Spring Boot + MongoDB Java driver

## Vulnerable
```java
@PostMapping("/reset-password")
public ResponseEntity<Void> resetPassword(@RequestBody Map<String, Object> body) {
>>>     Document user = users.find(Filters.eq("resetToken", body.get("token"))).first();
    if (user == null) {
        return ResponseEntity.badRequest().build();
    }
    users.updateOne(Filters.eq("_id", user.getObjectId("_id")), Updates.combine(
            Updates.set("passwordHash", passwords.encode((String) body.get("newPassword"))),
            Updates.unset("resetToken")));
    return ResponseEntity.noContent().build();
}
```

## Secure
```java
+++ public record ResetRequest(@NotBlank String token, @NotBlank String newPassword) {}

@PostMapping("/reset-password")
+++ public ResponseEntity<Void> resetPassword(@Valid @RequestBody ResetRequest body) {
    Document user = users.find(Filters.eq("resetToken", body.token())).first();
    if (user == null) {
        return ResponseEntity.badRequest().build();
    }
    users.updateOne(Filters.eq("_id", user.getObjectId("_id")), Updates.combine(
            Updates.set("passwordHash", passwords.encode(body.newPassword())),
            Updates.unset("resetToken")));
    return ResponseEntity.noContent().build();
}
```

## Why
With `Map<String, Object>`, Jackson turns `{"token": {"$ne": null}}` into a nested `Map`, and the driver encodes a `Map` as an embedded document, so `Filters.eq` ends up sending `{resetToken: {$ne: null}}`: an operator, not a value.

## Fix
A record with `String` fields makes Jackson reject an object for `token` before the method runs (Spring answers 400), and `@NotBlank` rejects a missing or empty one. `Filters.eq` then only ever compares a string.
