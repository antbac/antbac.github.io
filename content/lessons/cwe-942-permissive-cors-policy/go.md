# CWE-942
applicability: native
context: net/http middleware

## Vulnerable
```go
func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
>>> 		if strings.HasSuffix(origin, "example.com") {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		next.ServeHTTP(w, r)
	})
}
```

## Secure
```go
+++ var allowedOrigins = map[string]bool{
+++ 	"https://app.example.com":   true,
+++ 	"https://admin.example.com": true,
+++ }

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
+++ 		if allowedOrigins[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		next.ServeHTTP(w, r)
	})
}
```

## Why
The suffix check accepts `https://evilexample.com` (anyone can register it) and `http://app.example.com` over plain HTTP, where a network attacker can inject a script. Either one can then read credentialed API responses.

## Fix
An exact lookup in a map of full origins (scheme, host and port) only trusts the listed sites. `Vary: Origin` stops caches from serving one origin's CORS answer to another.
