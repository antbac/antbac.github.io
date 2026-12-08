# CWE-601
applicability: native
context: ASP.NET Core MVC

## Vulnerable
```csharp
[HttpPost, AllowAnonymous]
public async Task<IActionResult> Login(LoginModel model, string? returnUrl)
{
    var result = await _signIn.PasswordSignInAsync(model.Email, model.Password, false, true);
    if (!result.Succeeded) return View(model);
>>>     return Redirect(returnUrl ?? "/");
}
```

## Secure
```csharp
[HttpPost, AllowAnonymous]
public async Task<IActionResult> Login(LoginModel model, string? returnUrl)
{
    var result = await _signIn.PasswordSignInAsync(model.Email, model.Password, false, true);
    if (!result.Succeeded) return View(model);
+++     if (Url.IsLocalUrl(returnUrl))      // "/cart" or "~/cart"; rejects "//host", "/\host", "https://…"
+++         return LocalRedirect(returnUrl);
+++     return RedirectToAction("Index", "Home");
}
```

## Why
`Redirect` accepts absolute URLs, so `/Account/Login?returnUrl=https://evil.example/Account/Login` hands the user to a fake login page the moment they sign in.

## Fix
`Url.IsLocalUrl` accepts only app-relative paths and rejects protocol-relative and backslash tricks, and `LocalRedirect` throws if it is ever given anything else, so the check can't be forgotten later.
