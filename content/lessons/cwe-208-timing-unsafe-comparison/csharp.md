# CWE-208
applicability: native
context: ASP.NET Core API-key middleware

## Vulnerable
```csharp
public async Task InvokeAsync(HttpContext ctx)
{
    var provided = ctx.Request.Headers["X-Api-Key"].ToString();
>>>     if (provided != _options.ApiKey)
    {
        ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return;
    }
    await _next(ctx);
}
```

## Secure
```csharp
public async Task InvokeAsync(HttpContext ctx)
{
    var provided = ctx.Request.Headers["X-Api-Key"].ToString();
+++     var providedHash = SHA256.HashData(Encoding.UTF8.GetBytes(provided));
+++     if (!CryptographicOperations.FixedTimeEquals(providedHash, _options.ApiKeySha256))
    {
        ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return;
    }
    await _next(ctx);
}
```

## Why
String `!=` is an ordinal comparison that stops at the first different character. The time to reject a key therefore depends on how much of it the caller got right, which is enough for an attacker to rebuild the key with many timed requests.

## Fix
`CryptographicOperations.FixedTimeEquals` (.NET Core 2.1 and later) examines every byte however early they differ. Comparing SHA-256 digests makes both inputs 32 bytes, so the length of the key doesn't leak either, and the configuration only needs to hold the key's hash.
