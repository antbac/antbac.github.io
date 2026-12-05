# CWE-611
applicability: native
context: libxml2

## Vulnerable
```cpp
std::string customer_from_invoice(const std::string& body) {
>>>     xmlDocPtr doc = xmlReadMemory(body.data(), static_cast<int>(body.size()), "invoice.xml",
>>>                                   nullptr, XML_PARSE_NOENT | XML_PARSE_DTDLOAD);
    if (!doc) throw std::runtime_error("bad xml");
    xmlChar* text = xmlNodeGetContent(xmlDocGetRootElement(doc));  // all text under <inv>, i.e. the customer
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
+++                                   nullptr, XML_PARSE_NONET | XML_PARSE_NO_XXE);  // no NOENT, no DTDLOAD
    if (!doc) throw std::runtime_error("bad xml");
    xmlChar* text = xmlNodeGetContent(xmlDocGetRootElement(doc));  // all text under <inv>, i.e. the customer
    std::string customer = text ? reinterpret_cast<char*>(text) : "";
    xmlFree(text);
    xmlFreeDoc(doc);
    return customer;
}
```

## Why
`XML_PARSE_NOENT` tells libxml2 to replace entity references with their values, and `XML_PARSE_DTDLOAD` lets it fetch external DTDs, so external entities in the request are loaded from disk or the network.

## Fix
Without `XML_PARSE_NOENT` and `XML_PARSE_DTDLOAD`, external entities are left unexpanded. `XML_PARSE_NO_XXE` (libxml2 2.13+) also stops any external DTD or entity from loading, even if a later change adds one of those flags back. `XML_PARSE_NONET` only blocks libxml2's own HTTP/FTP client, which is off by default since 2.13 and removed in 2.15; it never blocks `file://`. Keep `XML_PARSE_HUGE` off so the built-in expansion limits stop billion-laughs documents.
