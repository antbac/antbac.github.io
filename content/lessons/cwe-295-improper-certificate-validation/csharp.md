# CWE-295
applicability: native
context: ASP.NET Core IHttpClientFactory (.NET 7+)

## Vulnerable
```csharp
services.AddHttpClient("billing", c => c.BaseAddress = new Uri("https://billing.internal.example/"))
        .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
        {
            // internal CA isn't trusted on the build agents
>>>             ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => true
        });
```

## Secure
```csharp
var policy = new X509ChainPolicy
{
+++     TrustMode = X509ChainTrustMode.CustomRootTrust,
    RevocationMode = X509RevocationMode.NoCheck   // HttpClient's own default; see Fix
};
+++ policy.CustomTrustStore.ImportFromPemFile("/etc/ssl/certs/internal-ca.pem");

services.AddHttpClient("billing", c => c.BaseAddress = new Uri("https://billing.internal.example/"))
        .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
        {
+++             SslOptions = new SslClientAuthenticationOptions { CertificateChainPolicy = policy }
        });
```

## Why
The callback receives the platform's verdict in `errors` and throws it away by returning `true`. Untrusted, expired and wrong-hostname certificates are all accepted, so an interceptor can read and change every billing request. `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator` is the same bug with a more honest name.

## Fix
Leave validation to the platform and tell it which root to trust. `CustomRootTrust` builds the chain against the internal CA only, and with no custom callback, name mismatches and expired certificates are still rejected. `RevocationMode` is set because a new `X509ChainPolicy` starts with `Online`, which rejects every certificate whose revocation status can't be looked up, and many small internal CAs publish none. If yours does publish a revocation list, use `Online`.
