# CWE-611
applicability: native
context: Express + libxmljs2

## Vulnerable
```javascript
const express = require("express");
const libxmljs = require("libxmljs2");
const app = express();

app.post("/invoices", express.text({ type: "application/xml" }), (req, res) => {
>>>   const doc = libxmljs.parseXml(req.body, { noent: true, dtdload: true });
  const customer = doc.get("//customer")?.text();
  res.json({ message: `Invoice created for ${customer}` });
});
```

## Secure
```javascript
const express = require("express");
const libxmljs = require("libxmljs2");
const app = express();

app.post("/invoices", express.text({ type: "application/xml" }), (req, res) => {
+++   const doc = libxmljs.parseXml(req.body, { noent: false, dtdload: false, nonet: true });
  const customer = doc.get("//customer")?.text();
  res.json({ message: `Invoice created for ${customer}` });
});
```

## Why
`noent: true` sounds like "no entities" but means the opposite in libxml2: *substitute* entities. Combined with `dtdload`, a `SYSTEM "file:///…"` entity is read from disk and returned as the customer name.

## Fix
Leave entity substitution and DTD loading off and forbid network access with `nonet` (the old libxml2 bundled with libxmljs2 still has a built-in HTTP client). Note that libxmljs2's README now says it is no longer maintained, so prefer a maintained parser for new code. Pure-JavaScript parsers such as `fast-xml-parser` don't fetch external entities at all.
