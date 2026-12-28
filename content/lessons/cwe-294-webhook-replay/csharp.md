# CWE-294
applicability: native
context: ASP.NET Core minimal API + Dapper + Npgsql (Signatures.Valid checks an HMAC over id, timestamp and body)

## Vulnerable
```csharp
app.MapPost("/hooks/payments", async (HttpRequest req, NpgsqlDataSource source) =>
{
    string id = req.Headers["webhook-id"].ToString();
    string sentAt = req.Headers["webhook-timestamp"].ToString();
    using var reader = new StreamReader(req.Body);
    string body = await reader.ReadToEndAsync();
    if (!Signatures.Valid(id, sentAt, body, req.Headers["webhook-signature"].ToString()))
        return Results.Unauthorized();

    TopUp t = JsonSerializer.Deserialize<TopUp>(body, JsonSerializerOptions.Web)!;
    await using var db = await source.OpenConnectionAsync();
>>>     await db.ExecuteAsync("UPDATE wallets SET balance = balance + @Amount WHERE id = @Wallet", t);
    return Results.NoContent();
});
```

## Secure
```csharp
app.MapPost("/hooks/payments", async (HttpRequest req, NpgsqlDataSource source) =>
{
    string id = req.Headers["webhook-id"].ToString();
    string sentAt = req.Headers["webhook-timestamp"].ToString();
    using var reader = new StreamReader(req.Body);
    string body = await reader.ReadToEndAsync();
    if (!Signatures.Valid(id, sentAt, body, req.Headers["webhook-signature"].ToString()))
        return Results.Unauthorized();
+++     var age = DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(long.Parse(sentAt));
+++     if (age.Duration() > TimeSpan.FromMinutes(5)) return Results.Unauthorized();

    TopUp t = JsonSerializer.Deserialize<TopUp>(body, JsonSerializerOptions.Web)!;
    await using var db = await source.OpenConnectionAsync();
+++     await using var tx = await db.BeginTransactionAsync();
+++     int added = await db.ExecuteAsync(
+++         "INSERT INTO webhook_events (id) VALUES (@id) ON CONFLICT (id) DO NOTHING", new { id }, tx);
+++     if (added == 1)
+++         await db.ExecuteAsync("UPDATE wallets SET balance = balance + @Amount WHERE id = @Wallet", t, tx);
+++     await tx.CommitAsync();
    return Results.NoContent();
});
```

## Why
The handler checks who sent the message, but not when, or whether it has been here before. The ID and the timestamp are signed and ready to use, yet they play no part after the signature check. Any copy of the request, however old, adds the amount again.

## Fix
Messages more than five minutes away from the server's clock are refused (`Duration()` is the absolute value, so timestamps in the future count too). Within the window, the primary key on `webhook_events` lets only the first copy insert its ID, and only that copy changes the balance. The transaction keeps the two changes together.
