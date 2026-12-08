# CWE-601
applicability: native
context: net/http

## Vulnerable
```go
func loginHandler(w http.ResponseWriter, r *http.Request) {
	user, err := authenticate(r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	startSession(w, user)
>>> 	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusSeeOther)
}
```

## Secure
```go
// safeNext returns next only if it is a path on this site, otherwise "/".
func safeNext(next string) string {
+++ 	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") ||
+++ 		strings.ContainsFunc(next, func(c rune) bool { return c == '\\' || c < 0x20 || c == 0x7f }) {
		return "/"
	}
	return next
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	user, err := authenticate(r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	startSession(w, user)
+++ 	http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
}
```

## Why
`http.Redirect` passes absolute and protocol-relative URLs through unchanged, so `?next=https://evil.example/` or `?next=//evil.example/` sends the user off-site after login.

## Fix
Only a local path is accepted. The backslash and control-character check matters because browsers read `/\evil.example` and `/<tab>/evil.example` as links to another host.
