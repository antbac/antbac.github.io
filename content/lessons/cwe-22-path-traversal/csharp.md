# CWE-22
applicability: native
context: ASP.NET Core minimal API

## Vulnerable
```csharp
const string BaseDir = "/srv/app/files";

app.MapGet("/download", (string file) =>
>>>     Results.File(Path.Combine(BaseDir, file)));
```

## Secure
```csharp
static readonly string BaseDir = Path.GetFullPath("/srv/app/files") + Path.DirectorySeparatorChar;

app.MapGet("/download", (string file) =>
{
+++     string full = Path.GetFullPath(Path.Combine(BaseDir, file));
+++     if (!full.StartsWith(BaseDir, StringComparison.Ordinal) || !File.Exists(full))
+++         return Results.NotFound();
    return Results.File(full, "application/octet-stream");
});
```

## Why
`../../etc/passwd` climbs out of the folder, and `Path.Combine` *returns the second argument unchanged* if it's rooted (`/etc/passwd` or `C:\Windows\...`).

## Fix
`GetFullPath` resolves `..` segments; the prefix check (with a trailing separator) confirms the result is inside the base directory. `GetFullPath` only works on the path text and doesn't follow symlinks, so don't let untrusted users create links inside the base directory.
