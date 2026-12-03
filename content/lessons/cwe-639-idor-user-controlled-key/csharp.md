# CWE-639
applicability: native
context: EF Core

## Vulnerable
```csharp
app.MapGet("/invoices/{id:int}", async (int id, AppDb db) =>
>>>     await db.Invoices.FindAsync(id) is { } inv ? Results.Ok(inv) : Results.NotFound())
   .RequireAuthorization();
```

## Secure
```csharp
app.MapGet("/invoices/{id:int}", async (int id, ClaimsPrincipal user, AppDb db) =>
{
    var userId = user.FindFirstValue(ClaimTypes.NameIdentifier);
+++     var inv = await db.Invoices.FirstOrDefaultAsync(i => i.Id == id && i.OwnerId == userId);
    return inv is null ? Results.NotFound() : Results.Ok(inv);
}).RequireAuthorization();
```

## Why
Being logged in is the only requirement, so any user can read invoice 1, 2, 3, ... by changing the URL.

## Fix
Filter by the owner in the query itself (EF Core global query filters work well for multi-tenant apps).
