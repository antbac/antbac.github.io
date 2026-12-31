<!--
Tested with Go 1.27.5 and gcc (cgo): with width 16, height 67,108,865 and a 100,000-byte body, the vulnerable version ends in "malloc(): corrupted top size", and go build -asan reports a 100,000-byte write to a 64-byte region. The secure version returns "unsupported image size" for that, for a zero side and for 4097x1, and handles a 4x4 image. go vet reports nothing for either.
Sources:
  https://pkg.go.dev/cmd/cgo#hdr-Passing_pointers
  https://pkg.go.dev/unsafe#Slice
  https://go.dev/ref/spec#Integer_overflow
-->
# CWE-122
applicability: limited
context: cgo (image filter in a C library)

## Vulnerable
```go
// blurImage reads width*height RGBA pixels and hands them to a C library.
// width and height come from the header of an uploaded file.
func blurImage(r io.Reader, width, height uint32) error {
>>> 	buf := C.malloc(C.size_t(width * height * 4)) // uint32 arithmetic can wrap around
	defer C.free(buf)

>>> 	pixels := unsafe.Slice((*byte)(buf), int(width)*int(height)*4)
	if _, err := io.ReadFull(r, pixels); err != nil {
		return err
	}
	C.blur((*C.uchar)(buf), C.int(width), C.int(height))
	return nil
}
```

## Secure
```go
const maxSide = 4096

func blurImage(r io.Reader, width, height uint32) error {
+++ 	if width == 0 || height == 0 || width > maxSide || height > maxSide {
+++ 		return errors.New("unsupported image size")
+++ 	}
+++ 	pixels := make([]byte, int(width)*int(height)*4) // at most 64 MiB, on the Go heap
	if _, err := io.ReadFull(r, pixels); err != nil {
		return err
	}
	C.blur((*C.uchar)(&pixels[0]), C.int(width), C.int(height))
	return nil
}
```

## Why
A header that claims 16 × 67,108,865 pixels needs about 4 GB, but in `uint32` that product wraps around to `64`, so `C.malloc` returns a 64-byte block. `unsafe.Slice` then takes the developer's word that the block is 4 GB long, and `io.ReadFull` copies the upload into it. Every byte after the first 64 lands on the C heap's other blocks, and the attacker decides how many to send. Go's bounds checks do run, but against the made-up length.

## Fix
Reject absurd dimensions before doing arithmetic with them, then let `make` allocate the buffer, so its size and the slice's length are the same number and can't disagree. cgo lets you pass a pointer to Go memory for the duration of a call, as long as the C code doesn't keep it and the memory holds no Go pointers. If the C side must own the buffer, compute the size once, after the check, and use that one variable for both `C.malloc` and `unsafe.Slice`.
