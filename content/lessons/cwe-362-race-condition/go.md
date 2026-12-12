# CWE-362
applicability: native
context: net/http + database/sql (PostgreSQL) one-time referral reward

## Vulnerable
```go
func claimReward(w http.ResponseWriter, r *http.Request) {
	userID := currentUser(r).ID
	var claimed bool
	err := db.QueryRowContext(r.Context(),
		"SELECT EXISTS(SELECT 1 FROM reward_claims WHERE user_id = $1)", userID).Scan(&claimed)
>>> 	if err != nil || claimed {
		http.Error(w, "already claimed", http.StatusConflict)
		return
	}
>>> 	db.ExecContext(r.Context(), "INSERT INTO reward_claims (user_id) VALUES ($1)", userID)
	creditPoints(r.Context(), userID, 500)
	w.WriteHeader(http.StatusNoContent)
}
```

## Secure
```go
// schema: reward_claims.user_id is the PRIMARY KEY (or UNIQUE)
func claimReward(w http.ResponseWriter, r *http.Request) {
	userID := currentUser(r).ID
+++ 	res, err := db.ExecContext(r.Context(),
+++ 		"INSERT INTO reward_claims (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING", userID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
+++ 	if n, _ := res.RowsAffected(); n != 1 {
		http.Error(w, "already claimed", http.StatusConflict)
		return
	}
	creditPoints(r.Context(), userID, 500)
	w.WriteHeader(http.StatusNoContent)
}
```

## Why
"Already claimed?" is answered by one query and recorded by another. Concurrent requests from the same user all see `claimed = false`, and without a unique constraint every `INSERT` succeeds too, so the 500 points are credited once per parallel request.

## Fix
A primary key on `user_id` lets the database enforce "once per user". `INSERT … ON CONFLICT DO NOTHING` either inserts the claim or does nothing, atomically, and `RowsAffected` tells this request whether it won. Points are only credited when it did.
