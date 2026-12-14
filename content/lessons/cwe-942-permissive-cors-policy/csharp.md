# CWE-942
applicability: native
context: ASP.NET Core

## Vulnerable
```csharp
builder.Services.AddCors(options => options.AddPolicy("spa", policy =>
    policy
>>>         .SetIsOriginAllowed(_ => true)
        .AllowCredentials()
        .AllowAnyHeader()
        .AllowAnyMethod()));

var app = builder.Build();
app.UseCors("spa");
```

## Secure
```csharp
builder.Services.AddCors(options => options.AddPolicy("spa", policy =>
    policy
+++         .WithOrigins("https://app.example.com")
        .AllowCredentials()
        .WithHeaders("Content-Type")
        .WithMethods("GET", "POST")));

var app = builder.Build();
app.UseCors("spa");
```

## Why
ASP.NET Core throws if `AllowAnyOrigin()` is combined with `AllowCredentials()`. `SetIsOriginAllowed(_ => true)` gets around that check by approving every origin, so any website can make credentialed requests and read the responses.

## Fix
`WithOrigins` lists the exact origins allowed to read responses with credentials. Limiting headers and methods to what the front end uses narrows the policy further.
