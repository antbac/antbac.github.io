# CWE-125
applicability: limited
context: Reused buffer (Heartbleed pattern)

## Vulnerable
```java
private final byte[] scratch = new byte[64 * 1024];     // reused across connections

void echo(DataInputStream in, OutputStream out) throws IOException {
    int claimed = in.readUnsignedShort();                // length field from the client
    in.read(scratch, 0, claimed);                         // may read fewer bytes
>>>     out.write(scratch, 0, claimed);                       // echoes stale bytes too
}
```

## Secure
```java
void echo(DataInputStream in, OutputStream out) throws IOException {
    int claimed = in.readUnsignedShort();
+++     byte[] payload = in.readNBytes(claimed);              // fresh array, exactly what arrived
+++     if (payload.length != claimed) {
+++         throw new EOFException("payload shorter than declared length");
+++     }
    out.write(payload);
}
```

## Why
The JVM won't read outside the array, but *inside* the reused array sit bytes from previous connections. Echoing back `claimed` bytes when fewer arrived leaks them — the same effect as Heartbleed, without ever reading outside the array.

## Fix
Validate the declared length against what was actually received and don't share scratch buffers across trust boundaries.
