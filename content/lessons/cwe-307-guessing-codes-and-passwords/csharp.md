# CWE-307
applicability: native
context: ASP.NET Core Identity (Razor Pages login)

## Vulnerable
```csharp
public async Task<IActionResult> OnPostAsync()
{
    if (!ModelState.IsValid) return Page();

    var result = await _signInManager.PasswordSignInAsync(
>>>         Input.Email, Input.Password, Input.RememberMe, lockoutOnFailure: false);

    if (result.Succeeded) return LocalRedirect("/");
    if (result.RequiresTwoFactor) return RedirectToPage("./LoginWith2fa");

    ModelState.AddModelError("", "Wrong email or password.");
    return Page();
}
```

## Secure
```csharp
public async Task<IActionResult> OnPostAsync()
{
    if (!ModelState.IsValid) return Page();

    var result = await _signInManager.PasswordSignInAsync(
+++         Input.Email, Input.Password, Input.RememberMe, lockoutOnFailure: true);

    if (result.Succeeded) return LocalRedirect("/");
    if (result.RequiresTwoFactor) return RedirectToPage("./LoginWith2fa");

+++     ModelState.AddModelError("", "Wrong email or password, or too many attempts. Try again later.");
    return Page();
}
```

## Why
Identity has a lockout built in, but this call tells it not to count wrong passwords. It's an easy mistake to inherit, because the login page that comes with Identity passes `false` as well, with a comment that explains how to change it. An attacker can try a list of common passwords against one account for as long as they like.

## Fix
With `true`, Identity saves each failure on the user's row in the database. By default, five failures lock the account for five minutes; change that with `options.Lockout` in `AddIdentity` or `AddDefaultIdentity`. That still leaves up to 1,440 guesses a day, so refuse common passwords too. Identity also compares first and counts afterwards, so a burst of parallel guesses can get more than five of them checked. The message is the same whether the password was wrong or the account is locked, so it doesn't reveal which. Add an IP-based limit with ASP.NET Core's rate limiting middleware: it shrinks such bursts and slows down attackers who try one password on many accounts. Check older users too: the lockout is skipped for anyone whose `LockoutEnabled` column is `false`.
