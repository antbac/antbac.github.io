<!--
Sources (checked 2026-12):
- Go docs, "Avoiding SQL injection risk" (pass values as arguments, not fmt.Sprintf; placeholder syntax depends on the driver): https://go.dev/doc/database/sql-injection
- database/sql package docs (QueryRowContext args): https://pkg.go.dev/database/sql
- OWASP SQL Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- CodeQL go/sql-injection: https://codeql.github.com/codeql-query-help/go/go-sql-injection/
Tested with Go 1.26 + modernc.org/sqlite v1.64.0 (accepts $1): the payload returns the first user (admin) in the vulnerable version and sql.ErrNoRows in the secure one.
-->
# CWE-89
applicability: native
context: database/sql (PostgreSQL driver such as pgx)

## Vulnerable
```go
func findUser(ctx context.Context, db *sql.DB, username string) (User, error) {
	var u User
>>> 	query := fmt.Sprintf("SELECT id, email FROM users WHERE username = '%s'", username)
>>> 	err := db.QueryRowContext(ctx, query).Scan(&u.ID, &u.Email)
	return u, err
}
```

## Secure
```go
func findUser(ctx context.Context, db *sql.DB, username string) (User, error) {
	var u User
+++ 	err := db.QueryRowContext(ctx,
+++ 		"SELECT id, email FROM users WHERE username = $1", username,
+++ 	).Scan(&u.ID, &u.Email)
	return u, err
}
```

## Why
`fmt.Sprintf` (or `+`) builds the SQL text from user input. `username = "' OR '1'='1' --"` rewrites the WHERE clause so the query returns the first user in the table, often the admin.

## Fix
Pass values as extra arguments to `QueryContext`, `QueryRowContext` or `ExecContext`. The driver sends them separately from the SQL, so they can't change its structure. Placeholder syntax depends on the driver: `$1` for PostgreSQL, `?` for MySQL and SQLite. Table or column names can't be parameters; pick them from a fixed list.
