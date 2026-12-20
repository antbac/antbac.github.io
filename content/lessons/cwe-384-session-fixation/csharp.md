# CWE-384
applicability: native
context: ASP.NET Core minimal API

## Vulnerable
```csharp
app.MapPost("/login", async (HttpContext ctx, [FromForm] LoginForm form, UserService users) =>
{
    var user = await users.VerifyPasswordAsync(form.Email, form.Password);
    if (user is null) return Results.Unauthorized();

>>>     ctx.Session.SetString("UserId", user.Id.ToString());
    return Results.Redirect("/dashboard");
});
```

## Secure
```csharp
app.MapPost("/login", async (HttpContext ctx, [FromForm] LoginForm form, UserService users) =>
{
    var user = await users.VerifyPasswordAsync(form.Email, form.Password);
    if (user is null) return Results.Unauthorized();

    ctx.Session.Clear();   // drop anything stored before login
    var identity = new ClaimsIdentity(
        new[] { new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()) },
        CookieAuthenticationDefaults.AuthenticationScheme);
+++     await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme,
+++                           new ClaimsPrincipal(identity));   // fresh auth cookie
    return Results.Redirect("/dashboard");
});
```

## Why
ASP.NET Core's `ISession` is meant for temporary user data, not for authentication, and its cookie keeps the same value when the user logs in. Using it to remember who is logged in turns a pre-login session cookie, which an attacker can obtain and plant, into a logged-in one.

## Fix
Cookie authentication's `SignInAsync` issues a brand-new, data-protected authentication cookie at login, so nothing the browser had before login decides who the user is. Authorization then reads `ctx.User`, never the session. Clearing the session also stops pre-login data (a basket the attacker filled, say) from carrying over. `Clear()` empties the session but keeps its ID, and `ISession` has no way to issue a new one, so the attacker may still share it: keep nothing sensitive or authorization-related in the session after login.
