<!--
Sources (checked 2026-12):
- net/http Server fields: ReadTimeout, WriteTimeout "A zero or negative value means there will be no timeout"; ReadHeaderTimeout and IdleTimeout fall back to ReadTimeout: https://pkg.go.dev/net/http#Server
- http.ListenAndServe uses a Server with no timeouts; gosec G112 (no ReadHeaderTimeout, Slowloris) and G114 (ListenAndServe can't set timeouts): https://github.com/securego/gosec
- http.MaxBytesHandler (Go 1.18+) wraps Request.Body in MaxBytesReader: https://pkg.go.dev/net/http#MaxBytesHandler and https://pkg.go.dev/net/http#MaxBytesReader
- built-in min and max (Go 1.21+): https://go.dev/ref/spec#Min_and_max
- golang.org/x/time/rate: https://pkg.go.dev/golang.org/x/time/rate
- OWASP Denial of Service Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html
Tested with Go 1.27.5 against a real listener and a fake store that records the limit: the vulnerable handler passed ?limit=100000000 and ?limit=-5 through unchanged, read a 5 MB POST body in full, and kept a connection with unfinished headers open; the secure one passed 100 and 1, stopped the body at 1 MB with "http: request body too large", and closed the half-sent request once ReadHeaderTimeout expired.
-->
# CWE-770
applicability: native
context: net/http, database/sql

## Vulnerable
```go
func listItems(w http.ResponseWriter, r *http.Request) {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		limit = 50
	}
>>> 	items, err := store.List(r.Context(), limit) // ... ORDER BY id LIMIT $1
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(items)
}

func main() {
	http.HandleFunc("GET /api/items", listItems)
>>> 	log.Fatal(http.ListenAndServe(":8080", nil))
}
```

## Secure
```go
const maxPage = 100

func listItems(w http.ResponseWriter, r *http.Request) {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		limit = 50
	}
+++ 	limit = min(max(limit, 1), maxPage)
	items, err := store.List(r.Context(), limit) // ... ORDER BY id LIMIT $1
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(items)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/items", listItems)
	srv := &http.Server{
		Addr:              ":8080",
+++ 		Handler:           http.MaxBytesHandler(mux, 1<<20), // 1 MB per request body
+++ 		ReadHeaderTimeout: 5 * time.Second,
+++ 		ReadTimeout:       30 * time.Second,
+++ 		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}
```

## Why
`?limit=100000000` makes the database return the whole table and the handler hold all of it in memory. The server is open in two more ways: `http.ListenAndServe` has no timeouts, so a client that sends its headers one byte every few seconds (Slowloris) keeps a connection open forever, and `net/http` puts no cap on request bodies, so any handler that decodes JSON reads whatever size it is sent.

## Fix
`min` and `max` (built in since Go 1.21) clamp the page size to 1–100. An explicit `http.Server` closes connections that are too slow to send their headers or body, and `http.MaxBytesHandler` makes reads past 1 MB fail with `http: request body too large`. For login, search and other expensive routes, add a per-client rate limit with `golang.org/x/time/rate` or at the API gateway.
