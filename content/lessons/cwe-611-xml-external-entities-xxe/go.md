<!--
Sources (checked 2026-12):
- encoding/xml Decoder (no DTD processing; Strict mode rejects unknown entities; Entity map for extra replacements): https://pkg.go.dev/encoding/xml#Decoder
- github.com/lestrrat-go/libxml2 parser options (XMLParseNoEnt "substitute entities", XMLParseDTDLoad "load the external subset", XMLParseNoNet); its README (2026) says the repository is archived: https://pkg.go.dev/github.com/lestrrat-go/libxml2/parser
- OWASP XML External Entity Prevention Cheat Sheet (libxml2: make sure XML_PARSE_NOENT and XML_PARSE_DTDLOAD are not set): https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
- OWASP Vancouver, "Golang XXE" (2020): https://owasp.org/www-chapter-vancouver/assets/presentations/2020-08_Golang_XXE.pdf
Tested with Go 1.24.7, github.com/lestrrat-go/libxml2 (v0.0.0-20260709020957-3f0f7bd60b63) and libxml2 2.9.14: the vulnerable handler returns the contents of a local file referenced by <!ENTITY x SYSTEM "file:///...">. The encoding/xml handler returns 400 ("invalid character entity &x;") for that and for internal entities, and still parses normal invoices. The same libxml2 parser without NoEnt/DTDLoad leaves the entity unexpanded.
-->
# CWE-611
applicability: native
context: net/http + libxml2 bindings (cgo)

## Vulnerable
```go
import (
	"github.com/lestrrat-go/libxml2/parser"
	"github.com/lestrrat-go/libxml2/xpath"
)

>>> var xmlParser = parser.New(parser.XMLParseNoEnt | parser.XMLParseDTDLoad)

func createInvoice(w http.ResponseWriter, r *http.Request) {
>>> 	doc, err := xmlParser.ParseReader(r.Body)
	if err != nil {
		http.Error(w, "invalid XML", http.StatusBadRequest)
		return
	}
	defer doc.Free()
	customer := xpath.String(doc.Find("//customer/text()"))
	json.NewEncoder(w).Encode(map[string]string{"message": "Invoice created for " + customer})
}
```

## Secure
```go
+++ import "encoding/xml" // never reads DTDs or external entities

type invoice struct {
	Customer string `xml:"customer"`
}

func createInvoice(w http.ResponseWriter, r *http.Request) {
	var inv invoice
+++ 	if err := xml.NewDecoder(r.Body).Decode(&inv); err != nil {
		http.Error(w, "invalid XML", http.StatusBadRequest)
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"message": "Invoice created for " + inv.Customer})
}
```

## Why
Go's own XML package can't do XXE, so it comes in with cgo bindings to libxml2, often added for XPath or schema validation. `XMLParseNoEnt` means "substitute entities" and `XMLParseDTDLoad` loads external DTDs, so `<!ENTITY x SYSTEM "file:///app/.env">` with `&x;` in `<customer>` puts the file into the response.

## Fix
`encoding/xml` doesn't process DTDs at all: it skips the `DOCTYPE` and, in its default strict mode, rejects an undeclared entity such as `&x;` with a syntax error. If you need libxml2, leave out `XMLParseNoEnt` and `XMLParseDTDLoad` and add `XMLParseNoNet`. The binding used here is archived, so prefer the standard library for new code.
