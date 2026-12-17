<!--
Sources (checked 2026-12):
- net/http Error: "It does not otherwise end the request; the caller should ensure no further writes are done to w.": https://pkg.go.dev/net/http#Error
- Same bug in a Gin middleware (rejected non-admins but didn't stop the chain; GET leaked data and POST actions succeeded despite a FORBIDDEN response; fixed by adding c.Abort()): GHSA-xfx2-prg5-jq3g, https://github.com/advisories/GHSA-xfx2-prg5-jq3g
- CWE-863: https://cwe.mitre.org/data/definitions/863.html
Tested with Go 1.24.7 (httptest): the vulnerable handler answers a regular user's POST /admin/promote user_id=<own id> with 403 "forbidden" and still sets their role to admin (Go logs "superfluous response.WriteHeader call"); the secure handler returns 403 and changes nothing, and an admin still gets 204. go vet does not report the missing return.
-->
# CWE-863
applicability: native
context: net/http

## Vulnerable
```go
func promote(w http.ResponseWriter, r *http.Request) {
	if u := currentUser(r); u == nil || u.Role != "admin" {
>>> 		http.Error(w, "forbidden", http.StatusForbidden)
	}
	id, err := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	if err != nil {
		http.Error(w, "bad user_id", http.StatusBadRequest)
		return
	}
	if err := users.SetRole(r.Context(), id, "admin"); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

## Secure
```go
func promote(w http.ResponseWriter, r *http.Request) {
	if u := currentUser(r); u == nil || u.Role != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
+++ 		return
	}
	id, err := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	if err != nil {
		http.Error(w, "bad user_id", http.StatusBadRequest)
		return
	}
	if err := users.SetRole(r.Context(), id, "admin"); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

## Why
The check is there and asks the right question, but `http.Error` only writes a response; it doesn't stop the handler. Without a `return`, the code falls through and runs `SetRole` anyway. Mallory sends `POST /admin/promote` with her own `user_id`, gets `403 forbidden` back, and is an admin. Tests that only look at the status code pass, and `go vet` doesn't flag it.

## Fix
`return` right after `http.Error`, every time. The same slip happens in frameworks: in Gin, a middleware that rejects a request must call `c.AbortWithStatus` (or `c.Abort()`) or the next handlers still run. A test that checks the *effect* (the role didn't change), not just the status code, catches it.
