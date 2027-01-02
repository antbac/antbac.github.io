# CWE-346
applicability: native
context: net/http (Go 1.25+), a local build helper

## Vulnerable
```go
func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /logs", showLogs)
	mux.HandleFunc("POST /run", runTask)

	csrf := http.NewCrossOriginProtection()
>>> 	log.Fatal(http.ListenAndServe("127.0.0.1:7070", csrf.Handler(mux)))
}
```

## Secure
```go
+++ func localHostOnly(next http.Handler) http.Handler {
+++ 	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
+++ 		switch r.Host {
+++ 		case "localhost:7070", "127.0.0.1:7070":
+++ 			next.ServeHTTP(w, r)
+++ 		default:
+++ 			http.Error(w, "unknown host", http.StatusForbidden)
+++ 		}
+++ 	})
+++ }

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /logs", showLogs)
	mux.HandleFunc("POST /run", runTask)

	csrf := http.NewCrossOriginProtection()
+++ 	log.Fatal(http.ListenAndServe("127.0.0.1:7070", localHostOnly(csrf.Handler(mux))))
}
```

## Why
`CrossOriginProtection` is a good defence against ordinary cross-site requests. It looks at `Sec-Fetch-Site` first and, if the browser didn't send that, refuses a `POST` whose `Origin` doesn't fit the `Host` header. A rebound page on plain HTTP sends no `Sec-Fetch-Site`, and its `Origin` and `Host` both say `evil.example:7070`, so they fit, and the attacker's page may start tasks. `GET` requests aren't checked at all, so it can read the logs as well. Two values that both come from the attacker's page agree with each other, and that proves nothing.

## Fix
`localHostOnly` compares `Host` with names that are written in the program, not with another part of the request. It wraps everything else, so it runs first and covers every route. The CSRF protection stays inside, for requests from other sites that go directly to `localhost:7070`. In Go, read `r.Host`: the server removes `Host` from `r.Header`, so `r.Header.Get("Host")` is always empty.
