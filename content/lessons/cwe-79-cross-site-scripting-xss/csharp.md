# CWE-79
applicability: native
context: ASP.NET Core minimal API

## Vulnerable
```csharp
app.MapGet("/greet", (string name) =>
>>>     Results.Content($"<h1>Hello, {name}!</h1>", "text/html"));
```

## Secure
```csharp
using System.Text.Encodings.Web;

app.MapGet("/greet", (string name) =>
+++     Results.Content($"<h1>Hello, {HtmlEncoder.Default.Encode(name)}!</h1>", "text/html"));

// In Razor views, @name is encoded automatically — avoid @Html.Raw(userInput).
```

## Why
The interpolated string becomes HTML as-is. `?name=<script>...</script>` executes in the visitor's browser.

## Fix
`HtmlEncoder` encodes the value for an HTML context. Razor does this for every `@expression` by default; `Html.Raw` and `MarkupString` switch it off.
