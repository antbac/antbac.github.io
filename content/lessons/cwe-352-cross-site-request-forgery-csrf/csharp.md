# CWE-352
applicability: native
context: ASP.NET Core MVC

## Vulnerable
```csharp
builder.Services.AddControllersWithViews();

public class AccountController : Controller
{
    [HttpPost, Authorize]
>>>     public async Task<IActionResult> ChangeEmail([FromForm] string email)
    {
        await _users.SetEmailAsync(User.Identity!.Name!, email);
        return RedirectToAction("Index");
    }
}
```

## Secure
```csharp
builder.Services.AddControllersWithViews(options =>
+++     options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));   // all unsafe verbs

builder.Services.ConfigureApplicationCookie(o =>
+++     o.Cookie.SameSite = SameSiteMode.Lax);

public class AccountController : Controller
{
    [HttpPost, Authorize]
    public async Task<IActionResult> ChangeEmail([FromForm] string email)
    {
        await _users.SetEmailAsync(User.Identity!.Name!, email);
        return RedirectToAction("Index");
    }
}
// Razor <form method="post"> tag helpers emit the __RequestVerificationToken field automatically.
```

## Why
MVC controller actions don't validate antiforgery tokens unless you ask them to. A malicious page can auto-submit a form to `ChangeEmail` using the victim's auth cookie.

## Fix
Register `AutoValidateAntiforgeryTokenAttribute` globally so every POST/PUT/PATCH/DELETE needs a valid token, and set `SameSite` on the auth cookie.
