# CWE-416
applicability: limited
context: Pooled ByteBuffers

## Vulnerable
```java
public CompletableFuture<Message> readMessage(SocketChannel ch) throws IOException {
    ByteBuffer buf = bufferPool.acquire();
    ch.read(buf);
    buf.flip();
>>>     bufferPool.release(buf);                                    // returned too early
>>>     return CompletableFuture.supplyAsync(() -> decode(buf));    // runs later, buf may be reused
}
```

## Secure
```java
public CompletableFuture<Message> readMessage(SocketChannel ch) throws IOException {
    ByteBuffer buf = bufferPool.acquire();
    byte[] copy;
    try {
        ch.read(buf);
        buf.flip();
+++         copy = new byte[buf.remaining()];
+++         buf.get(copy);                                          // take what we need
    } finally {
        buf.clear();
+++         bufferPool.release(buf);                                // release after last use
    }
    return CompletableFuture.supplyAsync(() -> decode(ByteBuffer.wrap(copy)));
}
```

## Why
The garbage collector rules out classic use-after-free, but pooled resources reintroduce it: the buffer is back in the pool and may be filled with another connection's bytes before `decode` runs. (Netty's reference-counted `ByteBuf` is the same idea.)

## Fix
Release pooled resources only after their last use (`finally`), and copy out data that must outlive the borrow.
