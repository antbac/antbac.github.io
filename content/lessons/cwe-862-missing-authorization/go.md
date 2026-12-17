<!--
Sources (checked 2026-12):
- net/http ServeMux patterns ("DELETE /api/users/{id}") and Request.PathValue (Go 1.22+): https://pkg.go.dev/net/http#ServeMux , https://pkg.go.dev/net/http#Request.PathValue
- net/http Error ("It does not otherwise end the request"): https://pkg.go.dev/net/http#Error
- OWASP API5:2023 Broken Function Level Authorization: https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/
- OWASP Authorization Cheat Sheet (deny by default, check on every request): https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
Tested with Go 1.24.7 (httptest, in-memory user store): with the vulnerable route a logged-in regular user's DELETE /api/users/1 returns 204 and deletes the admin; with the secure route it returns 403 and nothing is deleted, an anonymous request gets 401, and an admin still gets 204.
-->
# CWE-862
applicability: native
context: net/http (Go 1.22+ routing patterns)

## Vulnerable
```go
func deleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
>>> 	if err := users.Delete(r.Context(), id); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func routes(mux *http.ServeMux) {
>>> 	mux.Handle("DELETE /api/users/{id}", requireLogin(http.HandlerFunc(deleteUser)))
}
```

## Secure
```go
func requireRole(role string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := currentUser(r) // loaded by requireLogin from the server-side session
+++ 		if u == nil || u.Role != role {
+++ 			http.Error(w, "forbidden", http.StatusForbidden)
+++ 			return
+++ 		}
		next.ServeHTTP(w, r)
	})
}

func routes(mux *http.ServeMux) {
+++ 	mux.Handle("DELETE /api/users/{id}",
+++ 		requireLogin(requireRole("admin", http.HandlerFunc(deleteUser))))
}
```

## Why
`requireLogin` only proves that *someone* is logged in. Any user can copy the request the admin page would send and fire `DELETE /api/users/1` with their own session cookie, deleting the first account, which is often the founder's admin account. Hiding the button in the admin UI doesn't stop a request that never goes near the UI.

## Fix
A small `requireRole` middleware checks the role of the user loaded from the server-side session and stops with 403. The `return` after `http.Error` is what ends the request: `http.Error` only writes a response, and the handler would carry on without it. Because the check is part of the route registration, a reviewer sees the required role right next to the path.
