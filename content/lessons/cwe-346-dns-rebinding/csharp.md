# CWE-346
applicability: native
context: ASP.NET Core minimal API, a local helper service

## Vulnerable
```csharp
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(5005));
>>> builder.Configuration["AllowedHosts"] = "*";

var app = builder.Build();

app.MapGet("/documents", () =>
    Directory.EnumerateFiles(documentsDir).Select(Path.GetFileName));

app.MapGet("/documents/{name}", (string name) =>
    Results.File(Path.Combine(documentsDir, Path.GetFileName(name))));

app.Run();
```

## Secure
```csharp
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(5005));
+++ builder.Configuration["AllowedHosts"] = "localhost;127.0.0.1;[::1]";

var app = builder.Build();

app.MapGet("/documents", () =>
    Directory.EnumerateFiles(documentsDir).Select(Path.GetFileName));

app.MapGet("/documents/{name}", (string name) =>
    Results.File(Path.Combine(documentsDir, Path.GetFileName(name))));

app.Run();
```

## Why
`ListenLocalhost` keeps other computers out, but not the browser on this one. ASP.NET Core has a filter for host names built in, and `*` means "accept them all". The same line is in the `appsettings.json` of every new project, so many services run with it without anybody having decided that. A page at `http://evil.example:5005` that has been rebound to `127.0.0.1` can list the documents and read each of them.

## Fix
With a list of names, the built-in host filtering answers `400 Bad Request` to every other `Host` before your endpoints run. The names are written without a port and separated by semicolons. Normally this belongs in `appsettings.json`; it is set in code here to keep the example in one piece. Any program on the computer can still send the right `Host`, so for private documents also require a token.
