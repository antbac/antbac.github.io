# CWE-643
applicability: native
context: Express + @xmldom/xmldom + xpath

## Vulnerable
```javascript
const ordersDoc = new DOMParser().parseFromString(readFileSync("orders.xml", "utf8"), "text/xml");

app.get("/track", (req, res) => {
  const { order = "", email = "" } = req.query;
>>>   const found = xpath.select1(`/orders/order[@id='${order}' and email='${email}']`, ordersDoc);
  if (!found) return res.sendStatus(404);
  res.json(summarize(found));
});
```

## Secure
```javascript
const ordersDoc = new DOMParser().parseFromString(readFileSync("orders.xml", "utf8"), "text/xml");
+++ const FIND_ORDER = xpath.parse("/orders/order[@id=$id and email=$email]");

app.get("/track", (req, res) => {
  const { order = "", email = "" } = req.query;
+++   if (typeof order !== "string" || typeof email !== "string") return res.sendStatus(400);
+++   const found = FIND_ORDER.select1({ node: ordersDoc, variables: { id: order, email } });
  if (!found) return res.sendStatus(404);
  res.json(summarize(found));
});
```

## Why
The template literal splices the raw query parameters into the XPath text, so a `'` in `email` ends the string and `x' or '1'='1` turns the predicate into "true": `select1` returns the first order in the file, whoever it belongs to.

## Fix
`xpath.parse` compiles a constant expression once, and `select1` supplies the values through `variables`, so `$id` and `$email` are compared as plain strings and are never parsed. The type check rejects a repeated parameter such as `?email=a&email=b`, which Express turns into an array rather than a string.
