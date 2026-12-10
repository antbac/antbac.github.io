# CWE-338
applicability: native
context: net/http session cookies

## Vulnerable
```go
import (
	"encoding/hex"
>>> 	"math/rand"
	"net/http"
)

func newSessionID() string {
	b := make([]byte, 16)
	for i := range b {
>>> 		b[i] = byte(rand.Intn(256))
	}
	return hex.EncodeToString(b)
}
```

## Secure
```go
import (
+++ 	"crypto/rand"
	"encoding/hex"
	"net/http"
)

func newSessionID() string {
	b := make([]byte, 16)
+++ 	rand.Read(b) // never returns an error since Go 1.24; check it on older versions
	return hex.EncodeToString(b)
}
```

## Why
`math/rand` is documented as unsuitable for security-sensitive work. Depending on the Go version and how it was seeded, its output can be reproduced from the seed or predicted from earlier values, and session IDs are exactly what an attacker gets to see by logging in a few times.

## Fix
`crypto/rand.Read` fills the slice from the OS CSPRNG. 16 bytes gives 128 bits, the usual minimum for session identifiers. (`crypto/rand.Text`, added in Go 1.24, returns a ready-made random string.)
