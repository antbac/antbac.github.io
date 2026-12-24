<!--
Sources (checked 2026-12):
- os.LookupEnv tells "set but empty" apart from "not set"; os.Getenv returns "" for both: https://pkg.go.dev/os#LookupEnv
- cmd/link -X "Set the value of the string variable in importpath named name to value": https://pkg.go.dev/cmd/link
- embed (//go:embed copies files into the binary): https://pkg.go.dev/embed
- OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
Tested with Go 1.27.5 (go vet, go build): strings on the vulnerable binary prints the full postgres:// URL with the password, also after -ldflags "-s -w"; a password passed in with -ldflags "-X main.dbPassword=..." shows up in strings the same way. The secure binary contains neither, and exits with "JWT_SIGNING_KEY is not set" or "DATABASE_URL is not set" when a variable is missing or empty.
-->
# CWE-798
applicability: native
context: net/http, database/sql (pgx driver)

## Vulnerable
```go
func main() {
>>> 	jwtKey := []byte("s3ss10n-k3y-2019")
>>> 	db, err := sql.Open("pgx", "postgres://orders_app:Sup3rS3cret!@db.internal.example:5432/orders")
	if err != nil {
		log.Fatal(err)
	}
	http.Handle("POST /login", loginHandler(db, jwtKey))
	log.Fatal(http.ListenAndServe(":8080", nil))
}
```

## Secure
```go
// mustEnv stops the program at startup instead of running with a missing secret.
func mustEnv(name string) string {
	v, ok := os.LookupEnv(name)
+++ 	if !ok || v == "" {
+++ 		log.Fatalf("%s is not set", name)
+++ 	}
	return v
}

func main() {
+++ 	jwtKey := []byte(mustEnv("JWT_SIGNING_KEY"))
+++ 	db, err := sql.Open("pgx", mustEnv("DATABASE_URL")) // filled from a secrets manager at deploy time
	if err != nil {
		log.Fatal(err)
	}
	http.Handle("POST /login", loginHandler(db, jwtKey))
	log.Fatal(http.ListenAndServe(":8080", nil))
}
```

## Why
Both secrets are in the Git history, and the connection string is stored as-is in the compiled binary: `strings ./server | grep postgres` prints the database password, even after `-ldflags "-s -w"`. With the JWT key, anyone who has seen the code can sign their own tokens, for example as an admin. Passing a secret in with `-ldflags "-X main.dbPassword=..."` or `//go:embed .env` is the same mistake: the value still ends up inside the binary.

## Fix
The secrets are read when the program starts, from environment variables that the deployment fills from a secrets manager, so neither the repository nor the binary holds them and rotating one doesn't need a new build. `os.Getenv` returns `""` for a missing variable, which would quietly give an empty signing key; `mustEnv` refuses to start instead.
