# CWE-915
applicability: native
context: ASP.NET Core 8, EF Core

## Vulnerable
```csharp
[HttpPut("api/me")]
public async Task<IActionResult> UpdateProfile()
{
    var user = await _db.Users.FindAsync(User.GetId());
>>>     await TryUpdateModelAsync(user);      // binds every property it finds
    await _db.SaveChangesAsync();
    return Ok(user);
}

public class AppUser
{
    public int Id { get; set; }
    public string DisplayName { get; set; } = "";
    public string Bio { get; set; } = "";
    public bool IsAdmin { get; set; }
    public decimal CreditBalance { get; set; }
}
```

## Secure
```csharp
+++ public record ProfileUpdate([MaxLength(50)] string DisplayName,
+++                             [MaxLength(500)] string Bio);

[HttpPut("api/me")]
+++ public async Task<IActionResult> UpdateProfile([FromBody] ProfileUpdate input)
{
    var user = await _db.Users.FindAsync(User.GetId());
+++     user!.DisplayName = input.DisplayName;
+++     user.Bio = input.Bio;
    await _db.SaveChangesAsync();
    return Ok(new { user.DisplayName, user.Bio });
}
```

## Why
`TryUpdateModelAsync` without a list of properties binds every public setter on `AppUser` from the form or route values, so adding `IsAdmin=true&CreditBalance=10000` to the request changes them. Accepting the entity itself as an action parameter (`[FromBody] AppUser`) has the same problem.

## Fix
The action takes a `ProfileUpdate` record with only the editable fields and copies them explicitly, so binding can't reach `IsAdmin` or `CreditBalance`. If you must use `TryUpdateModelAsync`, pass the allowed properties (`u => u.DisplayName, u => u.Bio`), but a separate input model is easier to review.
