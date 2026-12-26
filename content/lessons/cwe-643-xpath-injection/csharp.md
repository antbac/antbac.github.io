# CWE-643
applicability: native
context: ASP.NET Core minimal API + LINQ to XML

## Vulnerable
```csharp
app.MapGet("/track", (string order, string email, XDocument orders) =>
{
>>>     XElement? found = orders.XPathSelectElement(
>>>         $"/orders/order[@id='{order}' and email='{email}']");
    return found is null ? Results.NotFound() : Results.Ok(OrderSummary.From(found));
});
```

## Secure
```csharp
app.MapGet("/track", (string order, string email, XDocument orders) =>
{
+++     XElement? found = orders.Root?.Elements("order").SingleOrDefault(o =>
+++         (string?)o.Attribute("id") == order && (string?)o.Element("email") == email);
    return found is null ? Results.NotFound() : Results.Ok(OrderSummary.From(found));
});
```

## Why
The interpolated string becomes the XPath expression, so an e-mail of `x' or '1'='1` makes every order match and `XPathSelectElement` returns the first one. A lone `'` makes it throw instead, and for many other malformed inputs the `XPathException` message quotes the whole expression, which an error page that shows exception messages would hand to the attacker.

## Fix
`XPathSelectElement` has no way to bind variables short of writing a custom `XsltContext`, so the secure version doesn't use XPath for the user's values at all: LINQ to XML walks the `order` elements and compares the attribute and the element in C#, where the input is only ever a string. `SingleOrDefault` also throws if two orders ever match, rather than quietly picking one.
