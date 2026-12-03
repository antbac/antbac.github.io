# CWE-94
applicability: native
context: Roslyn scripting

## Vulnerable
```csharp
using Microsoft.CodeAnalysis.CSharp.Scripting;

app.MapPost("/calc", async (CalcRequest req) =>
>>>     await CSharpScript.EvaluateAsync<object>(req.Expression));
```

## Secure
```csharp
using System.Data;

var arithmetic = new Regex(@"^[0-9+\-*/(). ]{1,200}$", RegexOptions.Compiled);

app.MapPost("/calc", (CalcRequest req) =>
{
+++     if (!arithmetic.IsMatch(req.Expression)) return Results.BadRequest();
+++     var result = new DataTable().Compute(req.Expression, null);   // arithmetic only
    return Results.Ok(new { result });
});
```

## Why
Roslyn compiles and runs real C#: `System.IO.File.ReadAllText("/etc/shadow")` or `System.Diagnostics.Process.Start(...)` executes on your server.

## Fix
Never compile user input. Restrict input to an arithmetic allow-list and evaluate it with a limited evaluator (or a small parser of your own) that cannot call methods.
