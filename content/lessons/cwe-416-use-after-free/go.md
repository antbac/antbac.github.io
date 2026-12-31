<!--
Tested with Go 1.27.5: with the vulnerable version, render("alice") followed by render("bobby") leaves both results reading "Statement for bobby"; the secure version keeps them apart.
-->
# CWE-416
applicability: limited
context: sync.Pool

## Vulnerable
```go
var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func renderStatement(acc Account) []byte {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	buf.Reset()
	fmt.Fprintf(buf, "Statement for %s: %d", acc.Name, acc.Balance)
>>> 	return buf.Bytes() // points into buf, which goes back to the pool right now
}
```

## Secure
```go
var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func renderStatement(acc Account) []byte {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	buf.Reset()
	fmt.Fprintf(buf, "Statement for %s: %d", acc.Name, acc.Balance)
+++ 	return bytes.Clone(buf.Bytes()) // the caller gets its own copy
}
```

## Why
`buf.Bytes()` doesn't copy anything: it returns a slice of the buffer's own memory. The deferred `Put` hands that buffer back as the function returns, so the next request can write into it while the first caller is still sending its slice. Alice asks for her statement and gets Bob's.

## Fix
Copy out whatever has to outlive the buffer (`bytes.Clone`), or write the response before calling `Put`. The rule for any pool: once you've given something back, keep no slice or pointer into it.
