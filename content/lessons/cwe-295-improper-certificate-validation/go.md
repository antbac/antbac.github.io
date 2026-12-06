# CWE-295
applicability: native
context: net/http + crypto/tls

## Vulnerable
```go
var billing = &http.Client{
	Timeout: 10 * time.Second,
	Transport: &http.Transport{
		// internal CA isn't in the container's trust store
>>> 		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	},
}
```

## Secure
```go
func newBillingClient() (*http.Client, error) {
	pem, err := os.ReadFile("/etc/ssl/certs/internal-ca.pem")
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("no certificates in internal-ca.pem")
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
+++ 			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}, nil
}
```

## Why
`InsecureSkipVerify: true` skips both the chain and the hostname check. Go's documentation warns that TLS is then open to man-in-the-middle attacks, and both CodeQL (`go/disabled-certificate-check`) and gosec (rule G402) flag it.

## Fix
Load the internal CA into a `CertPool` and set it as `RootCAs`. The client verifies the chain against that CA and checks the hostname, and fails loudly if the PEM file is empty instead of silently trusting nothing.
