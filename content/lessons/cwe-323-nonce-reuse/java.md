# CWE-323
applicability: native
context: JCA AES/GCM (encrypted customer notes)

## Vulnerable
```java
public byte[] encryptNotes(long customerId, String notes) throws GeneralSecurityException {
>>>     byte[] iv = ByteBuffer.allocate(12).putLong(customerId).array();
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
    cipher.updateAAD(Long.toString(customerId).getBytes(StandardCharsets.UTF_8));
    byte[] ct = cipher.doFinal(notes.getBytes(StandardCharsets.UTF_8));
    return ByteBuffer.allocate(iv.length + ct.length).put(iv).put(ct).array();
}
```

## Secure
```java
public byte[] encryptNotes(long customerId, String notes) throws GeneralSecurityException {
+++     byte[] iv = new byte[12];
+++     secureRandom.nextBytes(iv); // a shared SecureRandom field
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
    cipher.updateAAD(Long.toString(customerId).getBytes(StandardCharsets.UTF_8));
    byte[] ct = cipher.doFinal(notes.getBytes(StandardCharsets.UTF_8));
    return ByteBuffer.allocate(iv.length + ct.length).put(iv).put(ct).array();
}
```

## Why
Deriving the IV from `customerId` looks unique, but it is unique per customer, not per encryption. Every time a customer's notes are edited and saved, the new version is encrypted with the same key and IV as the old one, so anyone holding two versions (a database backup and the live table, or an audit history) can XOR them to learn how the two versions differ (or read one outright if they know the other) and recover the GCM authentication key from the two tags.

## Fix
A fresh 12-byte IV from `SecureRandom` on each call is different for every save, even of the same record. Binding the customer ID as associated data (`updateAAD`) is still a good idea; it just isn't a nonce. The JDK only refuses a key and IV pair that the *same* `Cipher` object used on its previous initialization, so it won't catch this across calls or objects.
