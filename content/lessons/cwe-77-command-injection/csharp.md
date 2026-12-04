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
`ArgumentList` prevents shell injection, but git still parses options: `--upload-pack=calc.exe` as the "URL" is read as an option naming a program for git to execute. In this exact call git then reads `dest` as the repository and stops, because the new empty directory isn't one, but the same option runs the named program as soon as git is given a local repository to clone from. Don't rely on argument order to save you: an option you didn't intend to pass is already the bug.

## Fix
Validate the value's format and insert `--` so git treats it strictly as a repository argument.
