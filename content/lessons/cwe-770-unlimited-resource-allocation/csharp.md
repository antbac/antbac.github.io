# CWE-770
applicability: native
context: ASP.NET Core rate limiting

## Vulnerable
```csharp
app.MapGet("/api/items", (AppDb db, int take = 50) =>
>>>     db.Items.OrderBy(i => i.Id).Take(take).ToListAsync());
```

## Secure
```csharp
using Microsoft.AspNetCore.RateLimiting;

+++ builder.Services.AddRateLimiter(o => o.AddFixedWindowLimiter("api", w =>
+++ {
+++     w.PermitLimit = 60;
+++     w.Window = TimeSpan.FromMinutes(1);
+++ }));
var app = builder.Build();
app.UseRateLimiter();

app.MapGet("/api/items", (AppDb db, int take = 50, int skip = 0) =>
+++     db.Items.OrderBy(i => i.Id).Skip(Math.Max(skip, 0)).Take(Math.Clamp(take, 1, 100)).ToListAsync())
   .RequireRateLimiting("api");
```

## Why
`?take=100000000` loads the full table into memory, and nothing stops a client from repeating that request thousands of times.

## Fix
Clamp page sizes and use the built-in rate limiter. Kestrel's `MaxRequestBodySize` caps uploads too.
