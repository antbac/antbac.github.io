# CWE-294
applicability: native
context: database/sql, called by the HTTP handler (signatureOK checks an HMAC over ID, SentAt and Body)

## Vulnerable
```go
func (s *server) handleTopUp(ctx context.Context, m message) error {
	if !signatureOK(m) || time.Since(m.SentAt).Abs() > 5*time.Minute {
		return errUnauthorized
	}
	var t topUp
	if err := json.Unmarshal(m.Body, &t); err != nil {
		return err
	}
>>> 	_, err := s.db.ExecContext(ctx,
>>> 		"UPDATE wallets SET balance = balance + $1 WHERE id = $2", t.Amount, t.Wallet)
	return err
}
```

## Secure
```go
func (s *server) handleTopUp(ctx context.Context, m message) error {
	if !signatureOK(m) || time.Since(m.SentAt).Abs() > 5*time.Minute {
		return errUnauthorized
	}
	var t topUp
	if err := json.Unmarshal(m.Body, &t); err != nil {
		return err
	}
+++ 	tx, err := s.db.BeginTx(ctx, nil)
+++ 	if err != nil {
+++ 		return err
+++ 	}
+++ 	defer tx.Rollback()
+++ 	res, err := tx.ExecContext(ctx,
+++ 		"INSERT INTO webhook_events (id) VALUES ($1) ON CONFLICT (id) DO NOTHING", m.ID)
+++ 	if err != nil {
+++ 		return err
+++ 	}
+++ 	if n, err := res.RowsAffected(); err != nil || n == 0 {
+++ 		return err // n == 0: already processed, nothing to do
+++ 	}
+++ 	if _, err := tx.ExecContext(ctx,
+++ 		"UPDATE wallets SET balance = balance + $1 WHERE id = $2", t.Amount, t.Wallet); err != nil {
+++ 		return err
+++ 	}
+++ 	return tx.Commit()
}
```

## Why
This one gets halfway: the signature is checked and old messages are refused. But a message stays fresh for five minutes, and nothing remembers that it was already handled. An attacker who can read the logs live, or a provider that resends after a timeout, gets the credit added once per copy.

## Fix
The signed ID is stored and the balance changed in one transaction. For a duplicate, the `INSERT` affects no rows and the function returns `nil`, so the provider gets a success answer and stops resending. If anything fails, `Rollback` also removes the ID, and a later retry can succeed.
