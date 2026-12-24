<!--
Tested with Go 1.27.5: the vulnerable setField(16, []byte{1}) flips isAdmin to true without any error or panic. The secure version returns "field outside record" for offset 16, offset -1 and a 4-byte value at offset 13, writes "abcd" at offset 12 correctly, and leaves isAdmin false. go vet reports nothing.
-->
# CWE-787
applicability: limited
context: unsafe pointer arithmetic

## Vulnerable
```go
type record struct {
	data    [16]byte
	isAdmin bool
}

// setField copies a field from a client message into the record.
// "Hot path", so someone skipped the bounds checks with unsafe.
func (r *record) setField(offset int, value []byte) {
	for i, b := range value {
>>> 		*(*byte)(unsafe.Add(unsafe.Pointer(&r.data[0]), offset+i)) = b
	}
}
```

## Secure
```go
type record struct {
	data    [16]byte
	isAdmin bool
}

func (r *record) setField(offset int, value []byte) error {
+++ 	if offset < 0 || offset > len(r.data) || len(value) > len(r.data)-offset {
+++ 		return errors.New("field outside record")
+++ 	}
+++ 	copy(r.data[offset:], value) // slicing and copy are bounds-checked
	return nil
}
```

## Why
`unsafe.Add` is pointer arithmetic with the seatbelt removed: Go doesn't check where the result points. `data` is 16 bytes and `isAdmin` sits right after it, so a client that sends offset `16` and the single byte `1` promotes itself to admin. No panic, no error, and nothing in the logs.

## Fix
Check that the whole range `[offset, offset+len(value))` fits inside `data`, with the subtraction written so it can't overflow, then copy with ordinary slices, which Go bounds-checks for you. The checks cost a nanosecond or two; reach for `unsafe` only when a profiler proves you need it, and never with offsets that came from a client.
