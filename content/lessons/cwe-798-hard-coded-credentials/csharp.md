# CWE-798
applicability: native
context: ASP.NET Core

## Vulnerable
```csharp
public class PaymentsClient
{
>>>     private const string ApiKey = "pk_prod_7f3a9c2e41b84d0f";
    private readonly HttpClient _http;

    public PaymentsClient(HttpClient http)
    {
        _http = http;
        _http.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
    }
}
```

## Secure
```csharp
public class PaymentsClient
{
    private readonly HttpClient _http;

+++     public PaymentsClient(HttpClient http, IOptions<PaymentsOptions> options)
    {
+++         var apiKey = options.Value.ApiKey
+++             ?? throw new InvalidOperationException("Payments:ApiKey is not configured");
        _http = http;
        _http.DefaultRequestHeaders.Add("X-Api-Key", apiKey);
    }
}

// Program.cs: user-secrets in development, Azure Key Vault in production
// builder.Configuration.AddAzureKeyVault(vaultUri, new DefaultAzureCredential());
// builder.Services.Configure<PaymentsOptions>(builder.Configuration.GetSection("Payments"));
```

## Why
A `const string` is compiled into the assembly's metadata, so ILSpy or `strings` on the DLL shows the key, as does the Git history. Every environment shares one key, and rotating it requires a new build.

## Fix
The key comes from configuration: `dotnet user-secrets` locally (stored outside the project folder) and Azure Key Vault in production, reached with a managed identity so no secret is needed to fetch the secret. The constructor throws if the key is missing.
