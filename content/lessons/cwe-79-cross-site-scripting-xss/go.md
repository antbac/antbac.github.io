<!--
Sources (checked 2026-12):
- html/template package docs (security model, contextual autoescaping, template.HTML is trusted content): https://pkg.go.dev/html/template
- net/http DetectContentType / ResponseWriter.Write sniffing: https://pkg.go.dev/net/http#DetectContentType
- OWASP XSS Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
Tested with Go 1.26 (httptest): the vulnerable handler is served as text/html and reflects the <img> tag; the html/template version encodes it.
-->
# CWE-79
applicability: native
context: net/http + html/template

## Vulnerable
```go
func greet(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
>>> 	fmt.Fprintf(w, "<h1>Hello, %s!</h1>", name)
}
```

## Secure
```go
import (
+++ 	"html/template" // not text/template
	"net/http"
)

+++ var greetTmpl = template.Must(template.New("greet").Parse(`<h1>Hello, {{.}}!</h1>`))

func greet(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
+++ 	if err := greetTmpl.Execute(w, name); err != nil {
		http.Error(w, "render failed", http.StatusInternalServerError)
	}
}
```

## Why
`fmt.Fprintf` writes `name` into the HTML unchanged, and because no `Content-Type` is set, `net/http` sniffs the body, sees `<h1>` and serves it as `text/html`. `?name=<img src=x onerror=alert(document.cookie)>` runs the attacker's script in the victim's browser.

## Fix
`html/template` escapes every `{{.}}` for the context it appears in (HTML text, attributes, URLs, JavaScript, CSS), so the payload is shown as text. `text/template` has the same API but escapes nothing, so check the import. Converting user data to `template.HTML`, `template.JS` or `template.URL` switches escaping off for that value.
