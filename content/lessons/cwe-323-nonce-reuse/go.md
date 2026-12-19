# CWE-323
applicability: native
context: crypto/cipher AES-GCM

## Vulnerable
```go
func seal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
>>> 	nonce := make([]byte, gcm.NonceSize())
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}
```

## Secure
```go
func seal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
+++ 	if _, err := rand.Read(nonce); err != nil {
+++ 		return nil, err
+++ 	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}
```

## Why
`make` returns a zeroed slice, and nothing ever fills it, so every message is sealed with the all-zero nonce. The code compiles, round-trips and passes tests, but all ciphertexts under this key share one keystream and their tags reveal GCM's authentication key, letting an attacker read and forge messages.

## Fix
`crypto/rand.Read` fills the nonce with 12 random bytes before each `Seal`, and passing `nonce` as the first argument prepends it to the output for decryption. On Go 1.24 and later, `cipher.NewGCMWithRandomNonce(block)` does both steps itself, so the nonce can't be forgotten.
