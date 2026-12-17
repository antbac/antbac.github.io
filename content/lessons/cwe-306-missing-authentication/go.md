<!--
Sources (checked 2026-12):
- net/http ServeMux patterns ("POST /path", Go 1.22+) and StripPrefix: https://pkg.go.dev/net/http#ServeMux
- crypto/subtle ConstantTimeCompare ("returns 1 if the two slices, x and y, have equal contents and 0 otherwise"; returns 0 immediately on a length mismatch): https://pkg.go.dev/crypto/subtle#ConstantTimeCompare
- os.Getenv returns "" for an unset variable: https://pkg.go.dev/os#Getenv
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- CWE-306: https://cwe.mitre.org/data/definitions/306.html
Tested with Go 1.24.7 (httptest): the vulnerable mux answers POST /internal/reset-config with no credentials (200 "ok", config reset); the secure one returns 401 with no header, "Bearer ", a wrong token and a one-character-short token, and 200 with the right token. Without the length check, an unset ADMIN_TOKEN makes want == "Bearer " and the header "Bearer " passes the comparison.
-->
# CWE-306
applicability: native
context: net/http (Go 1.22+ routing patterns)

## Vulnerable
```go
func main() {
	api := http.NewServeMux()
	api.HandleFunc("GET /orders", listOrders)

	mux := http.NewServeMux()
	mux.Handle("/api/", requireSession(http.StripPrefix("/api", api)))
	// quick fix for broken deployments; nobody outside knows this path
>>> 	mux.HandleFunc("POST /internal/reset-config", resetConfig)
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

## Secure
```go
func requireAdminToken(next http.Handler) http.Handler {
	token := os.Getenv("ADMIN_TOKEN")
+++ 	if len(token) < 32 {
+++ 		log.Fatal("ADMIN_TOKEN must be set to a long random value")
+++ 	}
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
+++ 		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
+++ 			http.Error(w, "unauthorized", http.StatusUnauthorized)
+++ 			return
+++ 		}
		next.ServeHTTP(w, r)
	})
}

func main() {
	api := http.NewServeMux()
	api.HandleFunc("GET /orders", listOrders)

	mux := http.NewServeMux()
	mux.Handle("/api/", requireSession(http.StripPrefix("/api", api)))
+++ 	mux.Handle("POST /internal/reset-config", requireAdminToken(http.HandlerFunc(resetConfig)))
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

## Why
In Go, middleware is whatever handler you wrap a route in, so protection depends on where each route is registered. Everything under `/api/` goes through `requireSession`, but the reset route was registered straight on the outer mux, outside the wrapper. `curl -X POST https://shop.example.com/internal/reset-config` with no cookie or token resets the configuration and gets `ok` back.

## Fix
The route is wrapped in a check that needs the admin token, compared with `subtle.ConstantTimeCompare` so response timing doesn't leak how much of it matched. The length check at startup matters in Go: `os.Getenv` returns `""` for a missing variable, and without the check the expected header would be just `Bearer `, which anyone can send. Wrapping the whole mux in a deny-by-default middleware with a short list of public paths makes a forgotten route fail closed too.
