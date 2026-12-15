# CWE-117
applicability: native
context: ASP.NET Core minimal API audit log

## Vulnerable
```csharp
app.MapPost("/orders/{id:int}/refund", (int id, RefundRequest req, ClaimsPrincipal user) =>
{
    refunds.Issue(id, req.Amount);
    File.AppendAllText("audit.log",
>>>         $"{DateTime.UtcNow:O} refund order={id} amount={req.Amount} by={user.Identity!.Name} note={req.Note}\n");
    return Results.Ok();
}).RequireAuthorization("Support");
```

## Secure
```csharp
app.MapPost("/orders/{id:int}/refund", (int id, RefundRequest req, ClaimsPrincipal user) =>
{
    refunds.Issue(id, req.Amount);
+++     string entry = JsonSerializer.Serialize(new {
+++         at = DateTime.UtcNow, action = "refund", order = id,
+++         amount = req.Amount, by = user.Identity!.Name, note = req.Note });
    File.AppendAllText("audit.log", entry + "\n");
    return Results.Ok();
}).RequireAuthorization("Support");
```

## Why
`req.Note` is free text from the request body. A support agent (or a stolen session) can put a newline and a fake `refund ... by=alice` line in the note, so the audit trail blames someone else for a refund, or makes a fraudulent one look approved.

## Fix
`System.Text.Json` writes the entry as a single JSON object and escapes newlines, quotes, control characters and non-ASCII characters in `note`, so a value can't create a second entry or overwrite the `by` field. Every audit record is exactly one line again.
