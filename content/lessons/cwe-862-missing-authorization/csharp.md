# CWE-862
applicability: native
context: ASP.NET Core controllers

## Vulnerable
```csharp
[ApiController, Route("api/users")]
[Authorize]
public class UserAdminController : ControllerBase
{
    [HttpDelete("{id:int}")]
>>>     public async Task<IActionResult> Delete(int id)
    {
        await _users.DeleteAsync(id);
        return NoContent();
    }
}
```

## Secure
```csharp
[ApiController, Route("api/users")]
+++ [Authorize(Roles = "Admin")]
public class UserAdminController : ControllerBase
{
    [HttpDelete("{id:int}")]
    public async Task<IActionResult> Delete(int id)
    {
        await _users.DeleteAsync(id);
        return NoContent();
    }
}
```

## Why
`[Authorize]` only requires *a* signed-in user. Every regular user can delete accounts by calling the API directly.

## Fix
Require the right role or policy (`[Authorize(Policy = "CanManageUsers")]`) for the whole admin controller.
