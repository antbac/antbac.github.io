# CWE-120
applicability: limited
context: Fixed-size record encoding

## Vulnerable
```java
private static final int NAME_LEN = 32;

byte[] encodeRecord(int id, String name) {
    byte[] record = new byte[4 + NAME_LEN];
    ByteBuffer.wrap(record).putInt(id);
    byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
>>>     System.arraycopy(nameBytes, 0, record, 4, nameBytes.length);
    return record;
}
```

## Secure
```java
private static final int NAME_LEN = 32;

byte[] encodeRecord(int id, String name) {
    byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
+++     if (nameBytes.length > NAME_LEN) {
+++         throw new IllegalArgumentException("name exceeds " + NAME_LEN + " bytes");
+++     }
    byte[] record = new byte[4 + NAME_LEN];
    ByteBuffer.wrap(record).putInt(id);
    System.arraycopy(nameBytes, 0, record, 4, nameBytes.length);
    return record;
}
```

## Why
The copy uses the input's length, not the destination's. The JVM throws `ArrayIndexOutOfBoundsException` instead of overflowing — but in a message consumer that one "poison" message can crash the worker repeatedly. (Also note: 32 *characters* can be up to 128 UTF-8 bytes.)

## Fix
Check the input size against the destination before copying and reject or truncate deliberately, with a clear error.
