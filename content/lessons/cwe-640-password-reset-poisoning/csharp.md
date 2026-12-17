# CWE-640
applicability: native
context: ASP.NET Core Identity

## Vulnerable
```csharp
[HttpPost, AllowAnonymous, ValidateAntiForgeryToken]
public async Task<IActionResult> ForgotPassword(ForgotPasswordModel model)
{
    var user = await _users.FindByEmailAsync(model.Email);
    if (user != null && await _users.IsEmailConfirmedAsync(user))
    {
        var token = await _users.GeneratePasswordResetTokenAsync(user);
>>>         var link = Url.Action("ResetPassword", "Account", new { email = user.Email, token }, Request.Scheme);
        await _email.SendAsync(user.Email!, "Reset your password", $"Open {link} to choose a new password.");
    }
    return View("ForgotPasswordConfirmation");
}
```

## Secure
```csharp
[HttpPost, AllowAnonymous, ValidateAntiForgeryToken]
public async Task<IActionResult> ForgotPassword(ForgotPasswordModel model)
{
    var user = await _users.FindByEmailAsync(model.Email);
    if (user != null && await _users.IsEmailConfirmedAsync(user))
    {
        var token = await _users.GeneratePasswordResetTokenAsync(user);
        // _site.PublicHost = "shop.example", bound from configuration
+++         var link = Url.Action("ResetPassword", "Account", new { email = user.Email, token },
+++                               protocol: "https", host: _site.PublicHost);
        await _email.SendAsync(user.Email!, "Reset your password", $"Open {link} to choose a new password.");
    }
    return View("ForgotPasswordConfirmation");
}
```

## Why
When `Url.Action` gets only a protocol, it fills in the host from `Request.Host`, which is whatever the client sent (or what forwarded-headers middleware took from `X-Forwarded-Host`). The token is fine; the address it is mailed to is the attacker's.

## Fix
Passing `host:` explicitly makes the link point at the configured public host. Also set `AllowedHosts` in `appsettings.json` to your real host names instead of `*`, so requests with a foreign `Host` are rejected before they reach any controller.
