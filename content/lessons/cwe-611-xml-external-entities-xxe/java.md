# CWE-611
applicability: native
context: Spring Boot + JAXP DOM

## Vulnerable
```java
@PostMapping(value = "/invoices", consumes = "application/xml")
public String createInvoice(@RequestBody byte[] body) throws Exception {
>>>     DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(body));
    String customer = doc.getElementsByTagName("customer").item(0).getTextContent();
    return "Invoice created for " + customer;
}
```

## Secure
```java
@PostMapping(value = "/invoices", consumes = "application/xml")
public String createInvoice(@RequestBody byte[] body) throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
+++     dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
+++     dbf.setXIncludeAware(false);
+++     dbf.setExpandEntityReferences(false);
    Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(body));
    String customer = doc.getElementsByTagName("customer").item(0).getTextContent();
    return "Invoice created for " + customer;
}
```

## Why
A default JAXP `DocumentBuilderFactory` processes inline DTDs and resolves external entities, so a `SYSTEM "file:///…"` or `"http://169.254.169.254/…"` entity is fetched and its contents land in `customer`.

## Fix
`disallow-doctype-decl` makes the parser reject any document with a `DOCTYPE`, which removes entities altogether. The other two settings are defence in depth. `SAXParserFactory`, `XMLInputFactory` and `TransformerFactory` each need their own equivalent settings.
