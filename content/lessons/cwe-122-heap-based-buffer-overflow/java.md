# CWE-122
applicability: limited
context: Integer overflow in size calculation

## Vulnerable
```java
private static final int RECORD_SIZE = 64;

ByteBuffer readRecords(DataInputStream in) throws IOException {
    int count = in.readInt();                                       // from the file header
>>>     ByteBuffer buf = ByteBuffer.allocateDirect(count * RECORD_SIZE); // can overflow int
    for (int i = 0; i < count; i++) {
        buf.put(in.readNBytes(RECORD_SIZE));
    }
    return buf.flip();
}
```

## Secure
```java
private static final int RECORD_SIZE = 64;
private static final int MAX_RECORDS = 10_000;

ByteBuffer readRecords(DataInputStream in) throws IOException {
    int count = in.readInt();
+++     if (count < 0 || count > MAX_RECORDS) {
+++         throw new IOException("invalid record count: " + count);
+++     }
+++     ByteBuffer buf = ByteBuffer.allocateDirect(Math.multiplyExact(count, RECORD_SIZE));
    for (int i = 0; i < count; i++) {
        buf.put(in.readNBytes(RECORD_SIZE));
    }
    return buf.flip();
}
```

## Why
`count * RECORD_SIZE` wraps around for large counts (e.g. `0x04000001 * 64` = `64`), allocating a tiny buffer for a huge loop. Java turns the overflow into `BufferOverflowException` rather than heap corruption — but the same arithmetic in JNI or `Unsafe` code is a genuine heap overflow.

## Fix
Bound counts from untrusted input and use `Math.multiplyExact`/`addExact`, which throw on overflow.
