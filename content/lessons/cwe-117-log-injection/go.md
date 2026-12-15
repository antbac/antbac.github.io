# CWE-117
applicability: native
context: net/http + log/slog

## Vulnerable
```go
func login(w http.ResponseWriter, r *http.Request) {
	user := r.FormValue("username")
	if !checkPassword(user, r.FormValue("password")) {
>>> 		log.Printf("login failed user=%s ip=%s", user, r.RemoteAddr)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	startSession(w, user)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
```

## Secure
```go
+++ var logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))

func login(w http.ResponseWriter, r *http.Request) {
	user := r.FormValue("username")
	if !checkPassword(user, r.FormValue("password")) {
+++ 		logger.Warn("login failed", "user", user, "ip", r.RemoteAddr)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	startSession(w, user)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
```

## Why
`log.Printf` with `%s` copies the username byte for byte. A username containing a line feed and a fake `login ok user=admin` line forges an entry, and an ESC sequence can rewrite what an admin's terminal shows.

## Fix
`slog`'s `JSONHandler` writes each event as one JSON object, with `user` as its own escaped string field, so newlines, quotes and ASCII control characters can't break the record. (With plain `log`, `%q` would at least quote and escape the value.)
