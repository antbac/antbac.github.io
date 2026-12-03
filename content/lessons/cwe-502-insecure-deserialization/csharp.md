# CWE-502
applicability: native
context: Newtonsoft.Json TypeNameHandling

## Vulnerable
```csharp
var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };

app.MapPost("/session/restore", async (HttpRequest req) =>
{
    var body = await new StreamReader(req.Body).ReadToEndAsync();
>>>     var state = JsonConvert.DeserializeObject<object>(body, settings);
    return Results.Ok(state);
});
```

## Secure
```csharp
public record UiState(string Theme);

app.MapPost("/session/restore", async (HttpRequest req) =>
{
+++     var state = await JsonSerializer.DeserializeAsync<UiState>(req.Body, JsonSerializerOptions.Web);   // System.Text.Json
+++     var theme = state?.Theme == "dark" ? "dark" : "light";
    return Results.Ok(new { theme });
});
```

## Why
`TypeNameHandling.All` lets the JSON choose which .NET type to instantiate via `$type`. Gadget types (e.g. `ObjectDataProvider`) execute code during deserialization. `BinaryFormatter` has the same flaw; since .NET 9 its in-box implementation always throws (it still works in .NET Framework and via an unsupported compatibility package).

## Fix
Deserialize into a fixed, concrete type with `System.Text.Json` (no type metadata). `JsonSerializerOptions.Web` (.NET 9+) applies ASP.NET Core's defaults, so the JSON key `theme` binds to `Theme`. If you need polymorphism, use `[JsonDerivedType]` with an explicit allow-list.
