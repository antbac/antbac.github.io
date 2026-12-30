# CWE-524
applicability: native
context: net/http behind a CDN that caches by file extension (web cache deception)

## Vulnerable
```go
func routes() *http.ServeMux {
	mux := http.NewServeMux()
>>> 	mux.HandleFunc("GET /account/", requireLogin(account))
	return mux
}

func account(w http.ResponseWriter, r *http.Request) {
	user := userFrom(r.Context())
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(user) // name, address, API key
}
```

## Secure
```go
func routes() *http.ServeMux {
	mux := http.NewServeMux()
+++ 	mux.HandleFunc("GET /account/{$}", requireLogin(account))
	return mux
}

func account(w http.ResponseWriter, r *http.Request) {
	user := userFrom(r.Context())
+++ 	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(user) // name, address, API key
}
```

## Why
In `ServeMux`, a pattern that ends in `/` matches everything below it, so `/account/x.css` also returns the account data. The CDN sees `.css`, takes it for a stylesheet and stores it. An attacker sends a logged-in victim that link, opens it afterwards, and gets the victim's API key from the CDN.

## Fix
`{$}` (Go 1.22 and later) matches only the exact address, so `/account/x.css` is now a `404`. The header is the second layer: it tells the CDN not to store the response, whatever the URL looks like. Check that no CDN rule overrides it.
