# CWE-77
applicability: native
context: Process.Start (argument injection)

## Vulnerable
```csharp
app.MapPost("/import", (ImportRequest req) =>
{
    var dest = Directory.CreateTempSubdirectory("import").FullName;
    var psi = new ProcessStartInfo("git") { UseShellExecute = false };
>>>     foreach (var a in new[] { "clone", req.RepoUrl, dest }) psi.ArgumentList.Add(a);
    Process.Start(psi)!.WaitForExit();
});
```

## Secure
```csharp
var repoUrl = new Regex(@"^https://github\.com/[\w.-]+/[\w.-]+(\.git)?$", RegexOptions.Compiled);

app.MapPost("/import", (ImportRequest req) =>
{
+++     if (!repoUrl.IsMatch(req.RepoUrl)) return Results.BadRequest();
    var dest = Directory.CreateTempSubdirectory("import").FullName;
    var psi = new ProcessStartInfo("git") { UseShellExecute = false };
+++     foreach (var a in new[] { "clone", "--", req.RepoUrl, dest }) psi.ArgumentList.Add(a);
    using var p = Process.Start(psi)!;
    if (!p.WaitForExit(TimeSpan.FromMinutes(2))) p.Kill(entireProcessTree: true);
    return Results.Ok();
});
```

## Why
`ArgumentList` prevents shell injection, but git still parses options: `--upload-pack=calc.exe` as the "URL" makes git execute a program.

## Fix
Validate the value's format and insert `--` so git treats it strictly as a repository argument.
