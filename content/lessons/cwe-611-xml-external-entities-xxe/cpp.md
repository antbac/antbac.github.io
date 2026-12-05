# CWE-611
applicability: native
context: libxml2

## Vulnerable
```cpp
std::string customer_from_invoice(const std::string& body) {
>>>     xmlDocPtr doc = xmlReadMemory(body.data(), static_cast<int>(body.size()), "invoice.xml",
>>>                                   nullptr, XML_PARSE_NOENT | XML_PARSE_DTDLOAD);
    if (!doc) throw std::runtime_error("bad xml");
    xmlChar* text = xmlNodeGetContent(xmlDocGetRootElement(doc));  // <customer>…</customer>
    std::string customer = text ? reinterpret_cast<char*>(text) : "";
    xmlFree(text);
    xmlFreeDoc(doc);
    return customer;
}
```

## Secure
```cpp
std::string customer_from_invoice(const std::string& body) {
+++     xmlDocPtr doc = xmlReadMemory(body.data(), static_cast<int>(body.size()), "invoice.xml",
+++                                   nullptr, XML_PARSE_NONET);  // no NOENT, no DTDLOAD
    if (!doc) throw std::runtime_error("bad xml");
    xmlChar* text = xmlNodeGetContent(xmlDocGetRootElement(doc));  // <customer>…</customer>
    std::string customer = text ? reinterpret_cast<char*>(text) : "";
    xmlFree(text);
    xmlFreeDoc(doc);
    return customer;
}
```

## Why
`XML_PARSE_NOENT` tells libxml2 to replace entity references with their values, and `XML_PARSE_DTDLOAD` lets it fetch external DTDs, so external entities in the request are loaded from disk or the network.

## Fix
Without `XML_PARSE_NOENT` and `XML_PARSE_DTDLOAD`, external entities are left unexpanded, and `XML_PARSE_NONET` blocks any network fetch. Keep `XML_PARSE_HUGE` off so the built-in expansion limits stop billion-laughs documents.
