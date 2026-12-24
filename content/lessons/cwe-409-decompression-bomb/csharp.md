# CWE-409
applicability: native
context: ASP.NET Core minimal API, .docx preview

## Vulnerable
```csharp
app.MapPost("/documents/preview", async (IFormFile file) =>
{
    using var zip = new ZipArchive(file.OpenReadStream(), ZipArchiveMode.Read);
    var entry = zip.GetEntry("word/document.xml");
    if (entry is null) return Results.BadRequest("Not a .docx file");
    using var reader = new StreamReader(entry.Open());
>>>     string xml = await reader.ReadToEndAsync();
    var doc = XDocument.Parse(xml);
    return Results.Ok(new { preview = WordText.Extract(doc, maxChars: 500) });
});
```

## Secure
```csharp
const long MaxXmlChars = 10_000_000;
var xmlLimits = new XmlReaderSettings
{
    DtdProcessing = DtdProcessing.Prohibit,
+++     MaxCharactersInDocument = MaxXmlChars,
    CloseInput = true,
};

app.MapPost("/documents/preview", (IFormFile file) =>
{
    using var zip = new ZipArchive(file.OpenReadStream(), ZipArchiveMode.Read);
    var entry = zip.GetEntry("word/document.xml");
    if (entry is null) return Results.BadRequest("Not a .docx file");
    if (entry.Length > MaxXmlChars) return Results.StatusCode(413); // declared size: Open() stops inflating there
    try
    {
+++         using var xml = XmlReader.Create(entry.Open(), xmlLimits);
        var doc = XDocument.Load(xml);
        return Results.Ok(new { preview = WordText.Extract(doc, maxChars: 500) });
    }
+++     catch (XmlException) { return Results.StatusCode(413); }
});
```

## Why
A `.docx` is a ZIP archive, and `word/document.xml` inside it is compressed. A few megabytes of upload can inflate to gigabytes of XML. `ReadToEndAsync` keeps all of it in memory as one string (two bytes per character), and `XDocument.Parse` then builds a tree that is larger still, to show a 500-character preview.

## Fix
`MaxCharactersInDocument` makes the `XmlReader` throw an `XmlException` as soon as the document passes the limit, and the reader pulls the entry through a small buffer, so the inflated XML is never held in full. Checking `entry.Length` first matters too: it is the size the archive declares, and .NET's `entry.Open()` stops inflating at that size, so a smaller declared size can't hide a bigger payload. Not every ZIP library does that (Java's `ZipInputStream` only compares sizes after inflating the whole entry), and the reader's own limit doesn't depend on it. `DtdProcessing.Prohibit` keeps out entity expansion, the XML version of the same trick (the "billion laughs" attack).
