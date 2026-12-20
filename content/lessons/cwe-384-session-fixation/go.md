# CWE-384
applicability: native
context: net/http + alexedwards/scs sessions

## Vulnerable
```go
func loginHandler(w http.ResponseWriter, r *http.Request) {
	userID, err := users.VerifyPassword(r.FormValue("email"), r.FormValue("password"))
	if err != nil {
		http.Error(w, "invalid login", http.StatusUnauthorized)
		return
	}
>>> 	sessionManager.Put(r.Context(), "userID", userID)
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}
```

## Secure
```go
func loginHandler(w http.ResponseWriter, r *http.Request) {
	userID, err := users.VerifyPassword(r.FormValue("email"), r.FormValue("password"))
	if err != nil {
		http.Error(w, "invalid login", http.StatusUnauthorized)
		return
	}
+++ 	if err := sessionManager.RenewToken(r.Context()); err != nil {
+++ 		http.Error(w, "internal error", http.StatusInternalServerError)
+++ 		return
+++ 	}
	sessionManager.Put(r.Context(), "userID", userID)
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}
```

## Why
`Put` stores the user under the session token the request arrived with. If the attacker started that session and planted its token in the victim's browser, the attacker's copy of the token is now logged in as the victim.

## Fix
`RenewToken` gives the session a new random token and deletes the old one from the store, keeping the data. Calling it before the privilege change, as the scs documentation recommends, means only the victim's browser holds the logged-in token. Call it again on logout and when a user gains a role.
