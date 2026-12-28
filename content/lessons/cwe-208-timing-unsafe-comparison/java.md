# CWE-208
applicability: native
context: Spring MVC signed unsubscribe links

## Vulnerable
```java
@GetMapping("/unsubscribe")
public String unsubscribe(@RequestParam String email, @RequestParam String sig)
        throws GeneralSecurityException {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(linkKey, "HmacSHA256"));
    String expected = HexFormat.of().formatHex(mac.doFinal(email.getBytes(UTF_8)));
>>>     if (!expected.equals(sig)) {
        throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    }
    subscriptions.remove(email);
    return "unsubscribed";
}
```

## Secure
```java
@GetMapping("/unsubscribe")
public String unsubscribe(@RequestParam String email, @RequestParam String sig)
        throws GeneralSecurityException {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(linkKey, "HmacSHA256"));
    byte[] expected = HexFormat.of().formatHex(mac.doFinal(email.getBytes(UTF_8))).getBytes(UTF_8);
+++     if (!MessageDigest.isEqual(expected, sig.getBytes(UTF_8))) {
        throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    }
    subscriptions.remove(email);
    return "unsubscribed";
}
```

## Why
`String.equals` compares character by character and returns at the first mismatch. For any victim address, an attacker can time requests with guessed signatures and recover the valid `sig` digit by digit, then unsubscribe (or, with the same pattern elsewhere, act for) any user.

## Fix
`MessageDigest.isEqual` has been constant-time since Java 6u17: it examines every byte regardless of where they differ. Use it, not `Arrays.equals` or `String.equals`, whenever one side is a MAC, token or other secret.
