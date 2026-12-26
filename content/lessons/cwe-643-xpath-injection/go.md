# CWE-643
applicability: native
context: net/http + antchfx/xmlquery

## Vulnerable
```go
func findOrder(doc *xmlquery.Node, orderID, email string) (*xmlquery.Node, error) {
>>> 	expr := fmt.Sprintf("/orders/order[@id='%s' and email='%s']", orderID, email)
	return xmlquery.Query(doc, expr)
}
```

## Secure
```go
func findOrder(doc *xmlquery.Node, orderID, email string) (*xmlquery.Node, error) {
+++ 	for _, o := range xmlquery.Find(doc, "/orders/order") {
+++ 		e := o.SelectElement("email")
+++ 		if o.SelectAttr("id") == orderID && e != nil && e.InnerText() == email {
+++ 			return o, nil
+++ 		}
+++ 	}
	return nil, nil
}
```

## Why
`fmt.Sprintf` with `%s` copies the query parameters into the XPath text, so a `'` ends the literal: `x' or '1'='1` matches every order and `Query` returns the first, while `x' or @id='1002` returns any order the caller names.

## Fix
`xmlquery` has no XPath variables, so user input stays out of the expression entirely: a constant path selects all orders and Go compares the `id` attribute and the `email` text as plain strings. Because the expression is a constant, `Find` can't panic on a malformed query either.
