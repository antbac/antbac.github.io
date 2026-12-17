<!--
Sources (checked 2026-12):
- golang-jwt/jwt v5 (v5.4.0) Parser.ParseUnverified: "parses the token but does not validate the signature. WARNING: Don't use this method unless you know what you're doing.": https://pkg.go.dev/github.com/golang-jwt/jwt/v5#Parser.ParseUnverified
- golang-jwt/jwt v5 parser options WithValidMethods ("heavily encouraged ... to prevent attacks"), WithIssuer, WithAudience (require the claim when set), WithExpirationRequired ("By default exp claim is optional"); ParseWithClaims returns the token together with the error when validation fails: https://pkg.go.dev/github.com/golang-jwt/jwt/v5 (parser.go, parser_option.go)
- MicahParks/keyfunc v3 (v3.9.2) NewDefault: JWKS from URLs with a background refresh goroutine: https://pkg.go.dev/github.com/MicahParks/keyfunc/v3
- GitHub CodeQL query go/missing-jwt-signature-check, flags JWTs parsed without signature verification (page not reachable from this session; confirmed via search results): https://codeql.github.com/codeql-query-help/go/go-missing-jwt-signature-check/
- OWASP JSON Web Token Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html
Tested with Go 1.24.7 (toolchain go1.25 for keyfunc), golang-jwt/jwt v5.4.0, keyfunc v3.9.2 and an httptest JWKS server: the vulnerable userID returns sub "1" for an alg "none" token and for an RS256 header with a garbage signature. The secure one returns "42" for a correctly signed RS256 token and rejects alg none, a garbage signature, HS256 signed with the JWKS JSON as secret, an expired token, a token without exp, a wrong audience and an empty header.
-->
# CWE-347
applicability: native
context: golang-jwt/jwt v5 + MicahParks/keyfunc v3

## Vulnerable
```go
func userID(r *http.Request) (string, error) {
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	var claims jwt.RegisteredClaims
	// the API gateway already validated the token, just read the claims
>>> 	if _, _, err := jwt.NewParser().ParseUnverified(raw, &claims); err != nil {
		return "", err
	}
	return claims.Subject, nil
}
```

## Secure
```go
const issuer = "https://login.example.com/"

var (
	jwks   keyfunc.Keyfunc // keyfunc.NewDefault([]string{issuer + ".well-known/jwks.json"}) in main
	parser = jwt.NewParser(
+++ 		jwt.WithValidMethods([]string{"RS256"}),
+++ 		jwt.WithIssuer(issuer),
+++ 		jwt.WithAudience("orders-api"),
+++ 		jwt.WithExpirationRequired(),
	)
)

func userID(r *http.Request) (string, error) {
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	var claims jwt.RegisteredClaims
+++ 	if _, err := parser.ParseWithClaims(raw, &claims, jwks.Keyfunc); err != nil {
		return "", err
	}
	return claims.Subject, nil
}
```

## Why
`ParseUnverified` only splits and decodes the token; the signature, expiry, issuer and audience are never checked. If a request reaches this service without going through the gateway (an internal caller, a second ingress, an SSRF bug elsewhere), the attacker writes `{"alg":"none"}` and `{"sub":"1"}`, base64url-encodes them, and is user 1. The library's own doc comment warns against it.

## Fix
`ParseWithClaims` checks the signature with a key from the issuer's JWKS (matched by `kid` and refreshed in the background by `keyfunc`), and the parser options pin RS256 and require the right issuer, audience and an `exp` claim, which golang-jwt treats as optional by default. Always check the returned error: on failure golang-jwt still returns the token and fills in the claims, so code that ignores `err` and reads them is just as unverified.
