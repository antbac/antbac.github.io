# CWE-643
applicability: native
context: javax.xml.xpath (JAXP)

## Vulnerable
```java
Element findOrder(Document orders, String orderId, String email)
        throws XPathExpressionException {
    XPath xp = XPathFactory.newInstance().newXPath();
>>>     String expr = "/orders/order[@id='" + orderId + "' and email='" + email + "']";
    return (Element) xp.evaluate(expr, orders, XPathConstants.NODE);
}
```

## Secure
```java
Element findOrder(Document orders, String orderId, String email)
        throws XPathExpressionException {
    XPath xp = XPathFactory.newInstance().newXPath();
+++     xp.setXPathVariableResolver(name -> switch (name.getLocalPart()) {
+++         case "id" -> orderId;
+++         case "email" -> email;
+++         default -> null;
+++     });
+++     String expr = "/orders/order[@id=$id and email=$email]";
    return (Element) xp.evaluate(expr, orders, XPathConstants.NODE);
}
```

## Why
String concatenation lets the caller's input write XPath syntax: an e-mail of `x' or '1'='1` makes the predicate true for every order, and `XPathConstants.NODE` returns the first one, so the guest sees someone else's order.

## Fix
`setXPathVariableResolver` is JAXP's equivalent of a prepared statement: the expression is a constant with `$id` and `$email` in it, and the resolver supplies the two values when the expression is evaluated. They are always strings to compare, never part of the expression.
