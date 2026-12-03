# CWE-863
applicability: native
context: ASP.NET Core authorization policies

## Vulnerable
```csharp
builder.Services.AddAuthorization(options =>
>>>     options.AddPolicy("AdminOnly", p => p.RequireClaim("role")));   // any role passes!

app.MapPost("/admin/promote/{id:int}", (int id, UserService users) => users.PromoteAsync(id))
   .RequireAuthorization("AdminOnly");
```

## Secure
```csharp
builder.Services.AddAuthorization(options =>
+++     options.AddPolicy("AdminOnly", p => p.RequireRole("admin")));

app.MapPost("/admin/promote/{id:int}", (int id, UserService users) => users.PromoteAsync(id))
   .RequireAuthorization("AdminOnly");
```

## Why
`RequireClaim("role")` only checks that the claim *exists*. A user whose role is `"customer"` satisfies the "AdminOnly" policy.

## Fix
Require the specific value (`RequireRole("admin")` or `RequireClaim("role", "admin")`) and add tests that call the endpoint with each non-admin role.
