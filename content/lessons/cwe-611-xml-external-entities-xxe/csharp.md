# CWE-611
applicability: native
context: ASP.NET Core + XmlReader

## Vulnerable
```csharp
[HttpPost("invoices")]
public IActionResult CreateInvoice()
{
    var settings = new XmlReaderSettings
    {
>>>         DtdProcessing = DtdProcessing.Parse,
>>>         XmlResolver = new XmlUrlResolver()
    };
    using var reader = XmlReader.Create(Request.Body, settings);
    var doc = XDocument.Load(reader);
    var customer = doc.Root?.Element("customer")?.Value;
    return Ok($"Invoice created for {customer}");
}
```

## Secure
```csharp
[HttpPost("invoices")]
public IActionResult CreateInvoice()
{
    var settings = new XmlReaderSettings
    {
+++         DtdProcessing = DtdProcessing.Prohibit,
+++         XmlResolver = null
    };
    using var reader = XmlReader.Create(Request.Body, settings);
    var doc = XDocument.Load(reader);
    var customer = doc.Root?.Element("customer")?.Value;
    return Ok($"Invoice created for {customer}");
}
```

## Why
`DtdProcessing.Parse` lets the document declare entities, and `XmlUrlResolver` fetches the URIs they point at (`file://`, `http://`), so the attacker chooses what the server reads and the response echoes it.

## Fix
`DtdProcessing.Prohibit` throws on any `DOCTYPE`, and a `null` resolver means nothing external is ever fetched. Modern .NET is safe by default; the bug appears when code copies old settings or adds a resolver "to make schemas work".
