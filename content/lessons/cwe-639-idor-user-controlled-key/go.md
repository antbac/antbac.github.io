<!--
Sources (checked 2026-12):
- database/sql QueryRowContext and ErrNoRows: https://pkg.go.dev/database/sql#DB.QueryRowContext
- net/http Request.PathValue (Go 1.22+): https://pkg.go.dev/net/http#Request.PathValue
- OWASP API1:2023 Broken Object Level Authorization: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/
- OWASP Insecure Direct Object Reference Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
Tested with Go 1.24.7 and modernc.org/sqlite v1.64.0 (SQLite accepts $1/$2 placeholders): a logged-in user reads their own invoice 1043 with both versions; the vulnerable handler also returns another user's invoice 1042, the secure one returns 404 for it.
-->
# CWE-639
applicability: native
context: net/http + database/sql

## Vulnerable
```go
func getInvoice(w http.ResponseWriter, r *http.Request) {
	var inv Invoice
	err := db.QueryRowContext(r.Context(),
>>> 		"SELECT id, owner_id, total_cents FROM invoices WHERE id = $1",
>>> 		r.PathValue("id"),
	).Scan(&inv.ID, &inv.OwnerID, &inv.TotalCents)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(inv)
}
```

## Secure
```go
func getInvoice(w http.ResponseWriter, r *http.Request) {
	var inv Invoice
	err := db.QueryRowContext(r.Context(),
+++ 		"SELECT id, owner_id, total_cents FROM invoices WHERE id = $1 AND owner_id = $2",
+++ 		r.PathValue("id"), currentUser(r).ID,
	).Scan(&inv.ID, &inv.OwnerID, &inv.TotalCents)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(inv)
}
```

## Why
The query is parameterized, so there's no SQL injection, but it fetches whatever invoice has that number, whoever owns it. The route sits behind the login middleware, so Alice is logged in, opens `/invoices/1043` (hers), edits the URL to `/invoices/1042`, and reads Bob's. A loop from 1 upwards reads everyone's.

## Fix
The owner check is part of the query, so another user's invoice simply isn't found and the handler returns 404 (which also doesn't confirm that it exists). The owner ID comes from the server-side session (`currentUser`), never from the request. Putting it in the `WHERE` clause, rather than comparing after loading, also works for updates and deletes, where there is no row to inspect first.
