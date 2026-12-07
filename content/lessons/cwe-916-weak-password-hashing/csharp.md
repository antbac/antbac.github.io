# CWE-916
applicability: native
context: .NET 8 System.Security.Cryptography

## Vulnerable
```csharp
public static string HashPassword(string password)
{
    byte[] salt = RandomNumberGenerator.GetBytes(16);
>>>     byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 1000, HashAlgorithmName.SHA1, 20);
    return $"{Convert.ToBase64String(salt)}.{Convert.ToBase64String(hash)}";
}
```

## Secure
```csharp
+++ private const int Iterations = 600_000;   // OWASP guidance for PBKDF2-HMAC-SHA256

public static string HashPassword(string password)
{
    byte[] salt = RandomNumberGenerator.GetBytes(16);
+++     byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);
+++     return $"{Iterations}.{Convert.ToBase64String(salt)}.{Convert.ToBase64String(hash)}";
}
```

## Why
The algorithm is right but the work factor isn't. 1,000 iterations of PBKDF2-HMAC-SHA1 is the decades-old default of the `Rfc2898DeriveBytes` constructor, and each guess costs only about 2,000 SHA-1 computations (every iteration is an HMAC, which is two SHA-1 calls), which modern crackers barely notice. OWASP asks for 600,000 iterations of the stronger HMAC-SHA256.

## Fix
Use PBKDF2-HMAC-SHA256 with 600,000 iterations and store the iteration count in the hash, so you can raise it later and re-hash at login. Verify with `CryptographicOperations.FixedTimeEquals`. In ASP.NET Core Identity, `PasswordHasher<TUser>` does all of this; raise its `IterationCount` option.
