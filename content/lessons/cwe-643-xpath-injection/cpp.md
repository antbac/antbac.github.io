# CWE-643
applicability: native
context: libxml2

## Vulnerable
```cpp
xmlNodePtr find_order(xmlDocPtr doc, const std::string& order_id, const std::string& email) {
    xmlXPathContextPtr ctx = xmlXPathNewContext(doc);
>>>     std::string expr = "/orders/order[@id='" + order_id + "' and email='" + email + "']";
    xmlXPathObjectPtr res = xmlXPathEvalExpression(BAD_CAST expr.c_str(), ctx);
    xmlNodePtr found = nullptr;
    if (res && res->nodesetval && res->nodesetval->nodeNr == 1)
        found = res->nodesetval->nodeTab[0];
    xmlXPathFreeObject(res);
    xmlXPathFreeContext(ctx);
    return found;
}
```

## Secure
```cpp
xmlNodePtr find_order(xmlDocPtr doc, const std::string& order_id, const std::string& email) {
    xmlXPathContextPtr ctx = xmlXPathNewContext(doc);
+++     xmlXPathRegisterVariable(ctx, BAD_CAST "id", xmlXPathNewCString(order_id.c_str()));
+++     xmlXPathRegisterVariable(ctx, BAD_CAST "email", xmlXPathNewCString(email.c_str()));
+++     xmlXPathObjectPtr res = xmlXPathEvalExpression(
+++         BAD_CAST "/orders/order[@id=$id and email=$email]", ctx);
    xmlNodePtr found = nullptr;
    if (res && res->nodesetval && res->nodesetval->nodeNr == 1)
        found = res->nodesetval->nodeTab[0];
    xmlXPathFreeObject(res);
    xmlXPathFreeContext(ctx);
    return found;
}
```

## Why
Concatenation turns the e-mail into XPath syntax. The code wisely insists on exactly one match, so `x' or '1'='1` (every order) fails, but `x' or @id='1002` matches precisely one order, the one the attacker chose, without knowing its e-mail address.

## Fix
`xmlXPathRegisterVariable` binds `$id` and `$email` on the context, and the expression is a string constant. The values are XPath string objects, compared as data and never parsed; the context takes ownership of them and frees them in `xmlXPathFreeContext`.
