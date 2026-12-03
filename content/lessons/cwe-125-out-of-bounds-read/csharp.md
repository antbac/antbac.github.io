# CWE-125
applicability: limited
context: ArrayPool<T> over-read

## Vulnerable
```csharp
app.MapPost("/echo", async (HttpRequest req, HttpResponse res) =>
{
    int len = int.Parse(req.Headers["X-Length"]!);
    byte[] buf = ArrayPool<byte>.Shared.Rent(len);      // may be LARGER than len
    await req.Body.ReadAsync(buf.AsMemory(0, len));
>>>     await res.Body.WriteAsync(buf);                     // whole array: stale pooled data
    ArrayPool<byte>.Shared.Return(buf);
});
```

## Secure
```csharp
app.MapPost("/echo", async (HttpRequest req, HttpResponse res) =>
{
    if (!int.TryParse(req.Headers["X-Length"], out int len) || len is < 0 or > 64 * 1024)
        return Results.BadRequest();
    byte[] buf = ArrayPool<byte>.Shared.Rent(len);
    try
    {
        int read = await req.Body.ReadAtLeastAsync(buf.AsMemory(0, len), len, throwOnEndOfStream: false);
+++         await res.Body.WriteAsync(buf.AsMemory(0, read));   // only bytes we actually received
    }
    finally { ArrayPool<byte>.Shared.Return(buf, clearArray: true); }
    return Results.Empty;
});
```

## Why
`Rent(len)` returns an array of *at least* `len` bytes, previously used by other requests. Writing the whole array — or `len` bytes when fewer arrived — leaks that old data.

## Fix
Only ever use the slice you filled (`AsMemory(0, read)`), validate declared lengths, and clear sensitive pooled buffers on return.
