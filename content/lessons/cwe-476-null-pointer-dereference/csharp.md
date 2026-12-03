# CWE-476
applicability: native
context: EF Core + nullable reference types

## Vulnerable
```csharp
app.MapGet("/users/{id:int}/city", async (int id, AppDb db) =>
{
    var user = await db.Users.Include(u => u.Address).FirstOrDefaultAsync(u => u.Id == id);
>>>     return user.Address.City;            // NullReferenceException when not found
});
```

## Secure
```csharp
#nullable enable

app.MapGet("/users/{id:int}/city", async (int id, AppDb db) =>
{
    var user = await db.Users.Include(u => u.Address).FirstOrDefaultAsync(u => u.Id == id);
+++     return user?.Address is { } address
+++         ? Results.Ok(address.City)
+++         : Results.NotFound();
});
```

## Why
`FirstOrDefaultAsync` returns `null` for unknown IDs. The dereference throws, so attackers can generate 500s (and noisy logs) at will.

## Fix
Enable nullable reference types — the compiler then warns about this exact line — and handle the "not found" case explicitly.
