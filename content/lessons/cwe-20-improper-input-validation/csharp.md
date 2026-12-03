# CWE-20
applicability: native
context: ASP.NET Core + DataAnnotations

## Vulnerable
```csharp
public record AddToCart(int ProductId, int Quantity);

[HttpPost("cart")]
public async Task<IActionResult> Add(AddToCart req)
{
    var product = await _db.Products.FindAsync(req.ProductId);
>>>     await _cart.AddAsync(UserId, product!, req.Quantity, product!.Price * req.Quantity);
    return Ok();
}
```

## Secure
```csharp
public record AddToCart(
    [Range(1, int.MaxValue)] int ProductId,
+++     [Range(1, 100)] int Quantity);

[ApiController]                       // returns 400 automatically when validation fails
public class CartController : ControllerBase
{
    [HttpPost("cart")]
    public async Task<IActionResult> Add(AddToCart req)
    {
        var product = await _db.Products.FindAsync(req.ProductId);
+++         if (product is null) return NotFound();
        await _cart.AddAsync(UserId, product, req.Quantity, product.Price * req.Quantity);
        return Ok();
    }
}
```

## Why
A negative or zero quantity is accepted, producing negative totals, and an unknown product ID crashes with a null reference.

## Fix
Declare constraints with DataAnnotations (or FluentValidation); `[ApiController]` enforces them before your code runs. Check lookups for `null`.
