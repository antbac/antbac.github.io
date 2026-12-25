# CWE-943
applicability: native
context: ASP.NET Core minimal API + MongoDB C# driver

## Vulnerable
```csharp
app.MapPost("/reset-password", async (HttpRequest req, IMongoCollection<BsonDocument> users) =>
{
    using var reader = new StreamReader(req.Body);
    var body = BsonDocument.Parse(await reader.ReadToEndAsync());
>>>     var filter = new BsonDocument("resetToken", body["token"]);
    var user = await users.Find(filter).FirstOrDefaultAsync();
    if (user is null) return Results.BadRequest();
    await SetPasswordAsync(user["_id"].AsObjectId, body["newPassword"].AsString);
    return Results.NoContent();
});
```

## Secure
```csharp
+++ record ResetRequest(string Token, string NewPassword);

+++ app.MapPost("/reset-password", async (ResetRequest body, IMongoCollection<User> users) =>
{
+++     if (string.IsNullOrEmpty(body.Token) || string.IsNullOrEmpty(body.NewPassword))
+++         return Results.BadRequest();
+++     var user = await users.Find(u => u.ResetToken == body.Token).FirstOrDefaultAsync();
    if (user is null) return Results.BadRequest();
    await SetPasswordAsync(user.Id, body.NewPassword);
    return Results.NoContent();
});
```

## Why
Parsing the body as a `BsonDocument` is a handy shortcut, but it keeps whatever shape the client sent. `body["token"]` can be the document `{ "$ne": null }`, and dropped into the filter it becomes an operator that matches any user with a pending reset.

## Fix
Binding to a record makes System.Text.Json refuse an object where `Token` is a `string`, and the request fails with 400 before the handler runs. The typed LINQ filter can then only compare strings. The empty check covers a missing field, which binds as `null`.
