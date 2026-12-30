# CWE-524
applicability: native
context: ASP.NET Core MVC with cookie login, behind a CDN that follows Cache-Control

## Vulnerable
```csharp
[Authorize]
public class AccountController(ShopDb db) : Controller
{
    [HttpGet("/account")]
>>>     [ResponseCache(Duration = 300)]
    public async Task<IActionResult> Index()
    {
        var id = User.FindFirstValue(ClaimTypes.NameIdentifier);
        return View(await db.Customers.SingleAsync(c => c.Id == id));
    }
}
```

## Secure
```csharp
[Authorize]
+++ [ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public class AccountController(ShopDb db) : Controller
{
    [HttpGet("/account")]
    public async Task<IActionResult> Index()
    {
        var id = User.FindFirstValue(ClaimTypes.NameIdentifier);
        return View(await db.Customers.SingleAsync(c => c.Id == id));
    }
}
```

## Why
`[ResponseCache]` doesn't store anything itself; it sets a header that others act on (a CDN, the browser, or ASP.NET Core's own response caching middleware if you enabled it). The default location is `Any`, so this one sends `Cache-Control: public,max-age=300`, which allows a CDN to store the page and give it to other visitors. `[Authorize]` doesn't help, because a request answered by the CDN never reaches the application.

## Fix
`NoStore = true` with `Location = None` sends `Cache-Control: no-store,no-cache`, so no cache should keep the page. On the class, it covers every action in the controller, including ones added later, unless an action has its own `[ResponseCache]`, which overrides the one on the class. If only the browser should cache a page, `ResponseCacheLocation.Client` sends `private` instead.
