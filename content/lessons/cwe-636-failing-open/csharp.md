# CWE-636
applicability: native
context: ASP.NET Core minimal API (a separate consent service decides who may read a patient's journal)

## Vulnerable
```csharp
app.MapGet("/patients/{id:int}/journal", async (int id, ClaimsPrincipal user,
    IConsentClient consent, IJournalStore journals, ILogger<Program> log) =>
{
>>>     bool allowed = true;
    try
    {
        allowed = await consent.MayReadAsync(user.Identity!.Name!, id);
    }
    catch (Exception ex)
    {
        log.LogError(ex, "Consent check failed for patient {Id}", id);
    }
    if (!allowed) return Results.Forbid();
    return Results.Ok(await journals.GetAsync(id));
}).RequireAuthorization();
```

## Secure
```csharp
app.MapGet("/patients/{id:int}/journal", async (int id, ClaimsPrincipal user,
    IConsentClient consent, IJournalStore journals, ILogger<Program> log) =>
{
+++     bool allowed = false;
    try
    {
        allowed = await consent.MayReadAsync(user.Identity!.Name!, id);
    }
    catch (Exception ex)
    {
        log.LogError(ex, "Consent check failed for patient {Id}", id);
+++         return Results.Problem("Consent can't be checked right now.", statusCode: 503);
    }
    if (!allowed) return Results.Forbid();
    return Results.Ok(await journals.GetAsync(id));
}).RequireAuthorization();
```

## Why
`allowed` starts as `true`, and only a successful answer changes it. If `MayReadAsync` throws, for example because the consent service is restarting or its `HttpClient` times out, the assignment never happens. The variable keeps its starting value, and any logged-in employee can read any patient's journal.

## Fix
The starting value is now "no", so any path that skips the check is refused, including one that somebody adds next year. The `catch` block also returns at once, with a `503` that tells staff to try again. A hospital may need a way in during an emergency. Build that as a separate function that asks for a reason and records who used it, not as a side effect of a timeout.
