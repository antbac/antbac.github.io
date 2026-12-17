# CWE-640
applicability: native
context: net/http

## Vulnerable
```go
func forgotPassword(w http.ResponseWriter, r *http.Request) {
	if user, err := users.ByEmail(r.Context(), r.FormValue("email")); err == nil {
		token := resetTokens.Issue(user) // crypto/rand, single-use, 30 min
>>> 		link := "https://" + r.Host + "/reset?token=" + url.QueryEscape(token)
		mailer.Send(user.Email, "Reset your password", "Open "+link+" to choose a new password.")
	}
	// same page whether or not the account exists
	http.Redirect(w, r, "/forgot-password/sent", http.StatusSeeOther)
}
```

## Secure
```go
var publicBaseURL = mustParseURL(os.Getenv("PUBLIC_BASE_URL")) // https://shop.example

func forgotPassword(w http.ResponseWriter, r *http.Request) {
	if user, err := users.ByEmail(r.Context(), r.FormValue("email")); err == nil {
		token := resetTokens.Issue(user) // crypto/rand, single-use, 30 min
+++ 		link := publicBaseURL.JoinPath("reset")
+++ 		link.RawQuery = url.Values{"token": {token}}.Encode()
		mailer.Send(user.Email, "Reset your password", "Open "+link.String()+" to choose a new password.")
	}
	// same page whether or not the account exists
	http.Redirect(w, r, "/forgot-password/sent", http.StatusSeeOther)
}
```

## Why
`r.Host` is the `Host` header of the request, chosen by the client. Escaping the token doesn't matter when the whole link points at `evil.example`.

## Fix
The link is built from a base URL parsed once from configuration. `JoinPath` returns a new `*url.URL`, so the shared `publicBaseURL` isn't modified by concurrent requests.
