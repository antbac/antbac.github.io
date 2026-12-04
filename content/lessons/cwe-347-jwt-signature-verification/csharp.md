# CWE-347
applicability: native
context: ASP.NET Core JwtBearer

## Vulnerable
```csharp
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = "https://login.example.com/",
            ValidAudience = "orders-api",
            // IDX10503 "signature validation failed" kept breaking staging; this fixed it
>>>             SignatureValidator = (token, parameters) => new JsonWebToken(token),
        };
    });
```

## Secure
```csharp
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
+++         options.Authority = "https://login.example.com/";   // signing keys from OIDC metadata
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = "https://login.example.com/",
            ValidAudience = "orders-api",
+++             ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
        };
    });
```

## Why
A custom `SignatureValidator` replaces signature checking entirely: this one just parses the token and hands it back as "validated". The issuer and audience checks still run, but they read claims the attacker wrote, so a token with the right `iss` and `aud` and a garbage signature is accepted. This snippet circulates as a "fix" for IDX10500/IDX10503 errors, which really mean the handler had no signing keys (IDX10500) or none of its keys matched the token (IDX10503), typically a missing `Authority`, stale keys or a `kid` mismatch.

## Fix
With `Authority` set, the handler downloads the issuer's signing keys from its OpenID Connect metadata and refreshes them when they rotate, which fixes the usual cause of these errors. `ValidAlgorithms` pins RS256, and the default `RequireSignedTokens = true` rejects unsigned tokens. Never override `SignatureValidator` to silence an error.
