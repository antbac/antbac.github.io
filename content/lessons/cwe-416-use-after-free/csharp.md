# CWE-416
applicability: limited
context: ArrayPool<T>

## Vulnerable
```csharp
public async Task HandleAsync(Stream stream)
{
    byte[] buffer = ArrayPool<byte>.Shared.Rent(4096);
    int n = await stream.ReadAsync(buffer);
>>>     ArrayPool<byte>.Shared.Return(buffer);             // back in the pool...
>>>     await ProcessAsync(buffer.AsMemory(0, n));        // ...but still in use
}
```

## Secure
```csharp
public async Task HandleAsync(Stream stream)
{
    byte[] buffer = ArrayPool<byte>.Shared.Rent(4096);
    try
    {
        int n = await stream.ReadAsync(buffer);
        await ProcessAsync(buffer.AsMemory(0, n));
    }
    finally
    {
+++         ArrayPool<byte>.Shared.Return(buffer, clearArray: true);  // after the last use
    }
}
```

## Why
After `Return`, another request can `Rent` the same array and overwrite it while `ProcessAsync` is still reading — data from two users gets mixed. It's use-after-free semantics in safe code.

## Fix
Return pooled arrays in a `finally` block after their final use, and clear them if they held sensitive data.
