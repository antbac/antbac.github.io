# CWE-338
applicability: native
context: ASP.NET Core invitation links

## Vulnerable
```csharp
public string CreateInviteToken(int workspaceId)
{
>>>     var rng = new Random(Environment.TickCount);
    var bytes = new byte[24];
>>>     rng.NextBytes(bytes);
    var token = WebEncoders.Base64UrlEncode(bytes);
    _db.Invites.Add(new Invite(workspaceId, token, DateTime.UtcNow.AddDays(7)));
    _db.SaveChanges();
    return token;
}
```

## Secure
```csharp
public string CreateInviteToken(int workspaceId)
{
+++     var bytes = RandomNumberGenerator.GetBytes(24);
    var token = WebEncoders.Base64UrlEncode(bytes);
    _db.Invites.Add(new Invite(workspaceId, token, DateTime.UtcNow.AddDays(7)));
    _db.SaveChanges();
    return token;
}
```

## Why
`System.Random` isn't designed for security, and here it is seeded with `Environment.TickCount`, the milliseconds since the machine booted, a 32-bit value. An attacker can try every plausible seed, regenerate the 24 bytes for each, and land on valid invitation tokens for other workspaces.

## Fix
`RandomNumberGenerator.GetBytes` uses the operating system's CSPRNG and needs no seed. For random strings or numbers, `RandomNumberGenerator.GetString` and `GetInt32` pick without bias.
