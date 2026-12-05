# CWE-611
applicability: native
context: Flask + lxml

## Vulnerable
```python
from flask import Flask, request
from lxml import etree

app = Flask(__name__)
>>> parser = etree.XMLParser(load_dtd=True, resolve_entities=True, no_network=False)

@app.post("/invoices")
def create_invoice():
>>>     doc = etree.fromstring(request.data, parser)
    customer = doc.findtext("customer")
    return {"message": f"Invoice created for {customer}"}
```

## Secure
```python
from flask import Flask, request
+++ from defusedxml import ElementTree as SafeET

app = Flask(__name__)

@app.post("/invoices")
def create_invoice():
+++     doc = SafeET.fromstring(request.data)  # raises on entity declarations
    customer = doc.findtext("customer")
    return {"message": f"Invoice created for {customer}"}
```

## Why
The parser is told to load the document's DTD, expand entities and allow network access, so `<!ENTITY x SYSTEM "file:///app/.env">` with `&x;` in `<customer>` reads the file and the response echoes it back.

## Fix
`defusedxml` refuses entity declarations and external references by default (raising `EntitiesForbidden`), so neither file reads nor billion laughs get through. If you must stay on lxml, use `XMLParser(resolve_entities=False, no_network=True, load_dtd=False)`.
