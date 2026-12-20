# CWE-352
applicability: native
context: net/http (Go 1.25+)

## Vulnerable
```go
func changeEmail(w http.ResponseWriter, r *http.Request) {
	user, err := sessionUser(r) // reads the session cookie
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
>>> 	db.SetEmail(user.ID, r.FormValue("email"))
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /account/email", changeEmail)
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

## Secure
```go
func changeEmail(w http.ResponseWriter, r *http.Request) {
	user, err := sessionUser(r) // reads the session cookie
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	db.SetEmail(user.ID, r.FormValue("email"))
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /account/email", changeEmail)
+++ 	csrf := http.NewCrossOriginProtection() // rejects cross-site POST, PUT, PATCH, DELETE
+++ 	log.Fatal(http.ListenAndServe(":8080", csrf.Handler(mux)))
}
```

## Why
A page on `evil.example` can auto-submit a hidden form to `/account/email`. The browser attaches the victim's session cookie, `sessionUser` finds a valid session, and the email changes to the attacker's address, ready for a password reset.

## Fix
Go 1.25's `CrossOriginProtection` uses the `Sec-Fetch-Site` header that browsers add (or, in older browsers, compares `Origin` with `Host`) and answers cross-site non-GET requests with `403`. No token to plumb through templates. Keep GET handlers read-only, since GET is always let through, and set `SameSite: http.SameSiteLaxMode` on the session cookie as a second layer.
