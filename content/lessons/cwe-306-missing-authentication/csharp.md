# CWE-306
applicability: native
context: ASP.NET Core minimal API

## Vulnerable
```csharp
builder.Services.AddAuthentication().AddCookie();
builder.Services.AddAuthorization();

>>> app.MapPost("/internal/reset-config", (ConfigService c) => c.ResetToDefaults());
```

## Secure
```csharp
builder.Services.AddAuthentication().AddCookie();
builder.Services.AddAuthorization(o =>
+++     o.FallbackPolicy = new AuthorizationPolicyBuilder()
+++         .RequireAuthenticatedUser().Build());      // every endpoint requires login by default

app.MapPost("/internal/reset-config", (ConfigService c) => c.ResetToDefaults())
   .RequireAuthorization(p => p.RequireRole("admin"));

app.MapGet("/health", () => "ok").AllowAnonymous();   // public endpoints opt out explicitly
```

## Why
Adding authentication services doesn't protect endpoints by itself. This endpoint has no authorization metadata, so anyone can call it.

## Fix
Set a `FallbackPolicy` that requires an authenticated user, making protection the default. Mark the few public endpoints with `AllowAnonymous()`.
