# CWE-916
applicability: native
context: golang.org/x/crypto/bcrypt

## Vulnerable
```go
const appSalt = "s3cure-app-salt"

func hashPassword(password string) string {
>>> 	sum := sha512.Sum512([]byte(appSalt + password))
	return hex.EncodeToString(sum[:])
}

func checkPassword(stored, password string) bool {
	return hashPassword(password) == stored
}
```

## Secure
```go
func hashPassword(password string) (string, error) {
	// returns ErrPasswordTooLong above bcrypt's 72-byte limit instead of truncating
+++ 	h, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	return string(h), err
}

func checkPassword(stored, password string) bool {
+++ 	return bcrypt.CompareHashAndPassword([]byte(stored), []byte(password)) == nil
}
```

## Why
SHA-512 is only about three times slower than SHA-256 on a GPU, still billions of guesses per second, and one fixed "salt" for the whole application is no salt at all: equal passwords still collide and the attacker builds one table for everyone. Being in the source, the constant also leaks with the code.

## Fix
`bcrypt.GenerateFromPassword` creates a random salt per password and stores the cost (12 here) in the hash; `CompareHashAndPassword` checks in constant time. Use `bcrypt.Cost` to find hashes made with an older, lower cost and re-hash them at login.
