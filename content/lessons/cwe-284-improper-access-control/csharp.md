# CWE-284
applicability: native
context: ASP.NET Core RequireHost

## Vulnerable
```csharp
app.MapGet("/admin/metrics", (MetricsService m) => m.Collect())
>>>    .RequireHost("localhost");       // matches the Host header — which the client sends
```

## Secure
```csharp
builder.Services.AddAuthorization(o =>
    o.AddPolicy("Ops", p => p.RequireRole("ops")));

app.MapGet("/admin/metrics", (MetricsService m) => m.Collect())
+++    .RequireAuthorization("Ops");
```

## Why
`RequireHost` is routing, not security: it compares against the HTTP `Host` header. `curl -H "Host: localhost" https://yourapp/admin/metrics` gets in.

## Fix
Use real authentication and authorization for sensitive endpoints. Restrict by network as an additional layer, at the infrastructure level.
