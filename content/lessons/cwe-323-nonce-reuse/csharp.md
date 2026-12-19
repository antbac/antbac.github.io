# CWE-323
applicability: native
context: .NET AesGcm (message sealing service)

## Vulnerable
```csharp
public sealed class MessageSealer(byte[] key)
{
    private readonly AesGcm _aes = new(key, tagSizeInBytes: 16);
>>>     private long _counter;

    public byte[] Seal(byte[] plaintext)
    {
        var output = new byte[12 + plaintext.Length + 16];
        var nonce = output.AsSpan(0, 12);
>>>         BinaryPrimitives.WriteInt64BigEndian(nonce[4..], ++_counter);
        _aes.Encrypt(nonce, plaintext, output.AsSpan(12, plaintext.Length), output.AsSpan(12 + plaintext.Length));
        return output;
    }
}
```

## Secure
```csharp
public sealed class MessageSealer(byte[] key)
{
    private readonly AesGcm _aes = new(key, tagSizeInBytes: 16);

    public byte[] Seal(byte[] plaintext)
    {
        var output = new byte[12 + plaintext.Length + 16];
        var nonce = output.AsSpan(0, 12);
+++         RandomNumberGenerator.Fill(nonce);
        _aes.Encrypt(nonce, plaintext, output.AsSpan(12, plaintext.Length), output.AsSpan(12 + plaintext.Length));
        return output;
    }
}
```

## Why
A counter nonce is only safe if it never repeats for the key's lifetime. This one lives in memory: it restarts at 1 every time the service restarts, and every replica behind the load balancer counts 1, 2, 3 on its own with the same key. Message number 1 from yesterday and message number 1 from today (or from the other pod) share a key and nonce, which leaks both plaintexts' XOR and the GCM authentication key.

## Fix
`RandomNumberGenerator.Fill` writes 12 fresh bytes from the OS CSPRNG into the nonce slot for every message, independent of restarts and replicas. Rotate the key before about 2^32 messages, NIST's limit for random 96-bit nonces.
