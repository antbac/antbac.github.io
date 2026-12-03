# CWE-787
applicability: limited
context: sun.misc.Unsafe off-heap memory

## Vulnerable
```java
// "Fast" off-heap record buffer using sun.misc.Unsafe
private final long base = UNSAFE.allocateMemory(16);

void setField(int offset, byte[] value) {        // offset/value from a network message
    for (int i = 0; i < value.length; i++) {
>>>         UNSAFE.putByte(base + offset + i, value[i]);
    }
}
```

## Secure
```java
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

// Java 22+ Foreign Memory API: off-heap, but bounds-checked
private final MemorySegment record = Arena.ofAuto().allocate(16);

void setField(int offset, byte[] value) {
+++     if (offset < 0 || offset > record.byteSize() - value.length) {
+++         throw new IllegalArgumentException("field outside record");
+++     }
+++     MemorySegment.copy(value, 0, record, ValueLayout.JAVA_BYTE, offset, value.length);
}
```

## Why
`Unsafe.putByte` writes to a raw address with no checks. An attacker-chosen offset writes up to ~2 GB before or after the 16-byte block, into whatever native memory lives there — the JVM's own safety guarantees are bypassed.

## Fix
Validate offset and length, and use `MemorySegment` (or plain arrays/`ByteBuffer`), which throw `IndexOutOfBoundsException` instead of corrupting memory.
