# CWE-434
applicability: native
context: ASP.NET Core IFormFile

## Vulnerable
```csharp
app.MapPost("/avatar", async (IFormFile avatar) =>
{
>>>     var path = Path.Combine("wwwroot/uploads", avatar.FileName);
    await using var fs = File.Create(path);
    await avatar.CopyToAsync(fs);
    return Results.Ok();
}).DisableAntiforgery();
```

## Secure
```csharp
var signatures = new Dictionary<string, byte[]>
{
    [".png"] = new byte[] { 0x89, 0x50, 0x4E, 0x47 },
    [".jpg"] = new byte[] { 0xFF, 0xD8, 0xFF },
};
const string UploadDir = "/srv/app/uploads";            // outside wwwroot

app.MapPost("/avatar", async (IFormFile avatar) =>
{
+++     if (avatar.Length is 0 or > 2_000_000) return Results.BadRequest();
+++     var ext = Path.GetExtension(avatar.FileName).ToLowerInvariant();
+++     if (!signatures.TryGetValue(ext, out var magic)) return Results.BadRequest();

    var header = new byte[magic.Length];
    await using (var s = avatar.OpenReadStream()) await s.ReadExactlyAsync(header);
+++     if (!header.SequenceEqual(magic)) return Results.BadRequest();

+++     var path = Path.Combine(UploadDir, $"{Guid.NewGuid():N}{ext}");
    await using var fs = File.Create(path);
    await avatar.CopyToAsync(fs);
    return Results.Ok();
});
```

## Why
Files land in `wwwroot` under the attacker's chosen name — `.html`/`.svg` become stored XSS on your domain, and `FileName` can contain path segments.

## Fix
Allow-list extensions, verify magic bytes, limit size, generate the file name and store outside `wwwroot`. Serve files through an endpoint that sets a safe `Content-Type`.
