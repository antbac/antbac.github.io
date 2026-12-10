<!--
Sources (checked 2026-12):
- encoding/gob, "Security": "This package is not designed to be hardened against adversarial inputs ... Care should be taken when decoding gob data from untrusted sources": https://pkg.go.dev/encoding/gob
- CVE-2024-34156 / GO-2024-3106 (gob Decoder.Decode stack exhaustion on deeply nested input, fixed in Go 1.22.7 and 1.23.1; follow-up to CVE-2022-30635): https://pkg.go.dev/vuln/GO-2024-3106
- gorilla/securecookie v1.1.2 (Decode checks length, then the HMAC, then the timestamp, and only then deserializes; default MaxLength 4096; SetSerializer(JSONEncoder{})): https://pkg.go.dev/github.com/gorilla/securecookie (source read from the module)
- OWASP Deserialization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html
Tested with Go 1.24.7 + github.com/gorilla/securecookie v1.1.2: a gob cookie forged locally for Session{UserID: 1, Role: "admin"} is accepted by the vulnerable loader. The secure loader accepts its own cookie and rejects the forged gob cookie, a valid cookie with the JSON payload swapped to admin, and a cookie signed with another key ("securecookie: the value is not valid").
-->
# CWE-502
applicability: native
context: net/http + encoding/gob cookie

## Vulnerable
```go
type Session struct {
	UserID int64
	Role   string
}

func loadSession(r *http.Request) (Session, error) {
	var s Session
	c, err := r.Cookie("session")
	if err != nil {
		return s, err
	}
	raw, err := base64.URLEncoding.DecodeString(c.Value)
	if err != nil {
		return s, err
	}
>>> 	err = gob.NewDecoder(bytes.NewReader(raw)).Decode(&s)
	return s, err
}
```

## Secure
```go
type Session struct {
	UserID int64
	Role   string
}

// hashKey: 32+ random bytes loaded from config. Cookies are written with cookies.Encode.
+++ var cookies = securecookie.New(hashKey, nil).SetSerializer(securecookie.JSONEncoder{})

func loadSession(r *http.Request) (Session, error) {
	var s Session
	c, err := r.Cookie("session")
	if err != nil {
		return s, err
	}
+++ 	err = cookies.Decode("session", c.Value, &s) // HMAC checked before anything is decoded
	return s, err
}
```

## Why
Go's `gob` and `json` only fill in data, so there's no pickle-style code execution. But the cookie is the attacker's: they encode `Session{UserID: 1, Role: "admin"}` with `gob` on their own machine, base64 it, and are now user 1 with admin rights. The `gob` docs also warn it isn't hardened against hostile input (deeply nested data crashed the decoder in CVE-2024-34156).

## Fix
`securecookie` (used by `gorilla/sessions`) rejects oversized values, then verifies an HMAC over the cookie and only decodes it if the signature matches, so a forged or edited cookie never reaches a decoder. The JSON serializer keeps the payload plain data. It's signed, not encrypted, so pass a block key too if the contents are secret; or keep sessions on the server and put only a random ID in the cookie.
