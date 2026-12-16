# CWE-190
applicability: native
context: ASP.NET Core minimal API + EF Core

## Vulnerable
```csharp
app.MapPost("/orders", async (OrderRequest req, ShopDb db, ClaimsPrincipal user) =>
{
    var product = await db.Products.FindAsync(req.ProductId);
    if (product is null) return Results.NotFound();
    if (req.Quantity <= 0) return Results.BadRequest();
>>>     int totalCents = product.PriceCents * req.Quantity;
    var account = await db.Accounts.SingleAsync(a => a.UserName == user.Identity!.Name);
    if (account.BalanceCents < totalCents) return Results.StatusCode(402);
    account.BalanceCents -= totalCents;
    await db.SaveChangesAsync();
    return Results.Ok(new { totalCents });
});
```

## Secure
```csharp
const int MaxQuantity = 1_000;

app.MapPost("/orders", async (OrderRequest req, ShopDb db, ClaimsPrincipal user) =>
{
    var product = await db.Products.FindAsync(req.ProductId);
    if (product is null) return Results.NotFound();
+++     if (req.Quantity is < 1 or > MaxQuantity) return Results.BadRequest();
+++     long totalCents = checked((long)product.PriceCents * req.Quantity);
    var account = await db.Accounts.SingleAsync(a => a.UserName == user.Identity!.Name);
    if (account.BalanceCents < totalCents) return Results.StatusCode(402);
    account.BalanceCents -= totalCents;
    await db.SaveChangesAsync();
    return Results.Ok(new { totalCents });
});
```

## Why
C# arithmetic is `unchecked` by default, so `PriceCents * Quantity` wraps. A large quantity turns the total negative, the balance check passes, and `BalanceCents -= totalCents` adds money to the attacker's account.

## Fix
The quantity is bounded, the multiplication is done in `long`, and `checked(...)` throws `OverflowException` if it would still overflow. (`<CheckForOverflowUnderflow>true</CheckForOverflowUnderflow>` in the project file makes all arithmetic checked.) `BalanceCents` is a `long` too.
