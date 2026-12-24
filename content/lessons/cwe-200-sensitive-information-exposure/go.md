<!--
Sources (checked 2026-12):
- encoding/json Marshal: "Each exported struct field becomes a member of the object, using the field name as the object key"; a "-" tag always omits the field: https://pkg.go.dev/encoding/json#Marshal
- net/http Handler: a panic is recovered and its stack trace goes to the server error log, not to the client: https://pkg.go.dev/net/http#Handler
- crypto/rand.Text (Go 1.24+), base32 random text: https://pkg.go.dev/crypto/rand#Text
- log/slog: https://pkg.go.dev/log/slog
- OWASP Error Handling Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
Tested with Go 1.27.5 (httptest, both handlers): the vulnerable one returned {"ID":1,"Name":"Ann","Email":"ann@example.com","PasswordHash":"$2a$12$abc","MFASecret":"JBSWY3DP"} and, when the lookup failed, "load user 1: dial tcp 10.0.3.17:5432: connect: connection refused"; the secure one returned {"id":1,"name":"Ann","email":"ann@example.com"} and "internal error, ref WY5LFRAF", with the full error in the slog line.
-->
# CWE-200
applicability: native
context: net/http, encoding/json

## Vulnerable
```go
type User struct {
	ID           int64  `db:"id"`
	Name         string `db:"name"`
	Email        string `db:"email"`
	PasswordHash string `db:"password_hash"`
	MFASecret    string `db:"mfa_secret"`
}

func me(w http.ResponseWriter, r *http.Request) {
	u, err := users.ByID(r.Context(), sessionUserID(r))
	if err != nil {
>>> 		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
>>> 	json.NewEncoder(w).Encode(u) // every exported field
}
```

## Secure
```go
type userView struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

func me(w http.ResponseWriter, r *http.Request) {
	u, err := users.ByID(r.Context(), sessionUserID(r))
	if err != nil {
		ref := rand.Text()[:8] // crypto/rand, Go 1.24+
		slog.Error("load user", "ref", ref, "err", err) // details stay in the logs
+++ 		http.Error(w, "internal error, ref "+ref, http.StatusInternalServerError)
		return
	}
+++ 	json.NewEncoder(w).Encode(userView{ID: u.ID, Name: u.Name, Email: u.Email})
}
```

## Why
`encoding/json` writes every exported field of a struct, and the `db:` tags don't change that, so the response includes `"PasswordHash"` and `"MFASecret"`. Go doesn't send stack traces to clients, but `http.Error(w, err.Error(), ...)` does the same job: wrapped errors such as `load user 42: dial tcp 10.0.3.17:5432: connect: connection refused` hand out internal addresses, SQL and file paths.

## Fix
The handler copies the allowed fields into a response struct, so a field added to `User` later stays private until someone adds it to `userView`. A `json:"-"` tag on the secret fields also works, but it is a deny-list that each new field has to remember. The client gets a generic message with a reference ID, and the real error goes to the log under the same ID.
