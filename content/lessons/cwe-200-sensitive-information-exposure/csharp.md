# CWE-200
applicability: native
context: ASP.NET Core

## Vulnerable
```csharp
var app = builder.Build();
>>> app.UseDeveloperExceptionPage();               // also in production

app.MapGet("/api/me", async (ClaimsPrincipal user, AppDb db) =>
>>>     await db.Users.SingleAsync(u => u.Email == user.Identity!.Name));   // whole entity
```

## Secure
```csharp
var app = builder.Build();
if (app.Environment.IsDevelopment())
    app.UseDeveloperExceptionPage();
else
+++     app.UseExceptionHandler("/error");          // generic message, details only in logs

public record UserView(int Id, string Name, string Email);

app.MapGet("/api/me", async (ClaimsPrincipal user, AppDb db) =>
    await db.Users.Where(u => u.Email == user.Identity!.Name)
+++         .Select(u => new UserView(u.Id, u.Name, u.Email))
        .SingleAsync());
```

## Why
The developer exception page shows stack traces, source snippets, headers and cookies. Returning the EF entity serializes everything, including `PasswordHash` and security stamps.

## Fix
Only enable detailed errors in Development, and project entities into response DTOs that list the allowed fields.
