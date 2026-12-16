<!--
Tested with Go 1.24.7 and gcc (cgo): setName with 35 'A's via C.strcpy leaves is_admin = 0x414141; the secure version rejects names of 32+ bytes, stores "ann" and a 31-byte name correctly, and leaves is_admin at 0.
-->
# CWE-120
applicability: limited
context: cgo

## Vulnerable
```go
/*
#include <stdlib.h>
#include <string.h>
struct user { char name[32]; int is_admin; };
*/
import "C"

func setName(u *C.struct_user, name string) {
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
>>> 	C.strcpy(&u.name[0], cs) // C's strcpy: no idea name is only 32 bytes
}
```

## Secure
```go
/*
#include <stdlib.h>
#include <string.h>
struct user { char name[32]; int is_admin; };
*/
import "C"

func setName(u *C.struct_user, name string) error {
+++ 	if len(name) >= len(u.name) { // leave room for the NUL
+++ 		return errors.New("name too long")
+++ 	}
	for i := 0; i < len(name); i++ {
+++ 		u.name[i] = C.char(name[i]) // u.name is a Go array: indexing is bounds-checked
	}
	u.name[len(name)] = 0
	return nil
}
```

## Why
Go checks bounds, but only on the Go side of the fence. `C.strcpy` is plain C, and it copies until the NUL no matter how big `u.name` is. A 35-byte name fills the 32-byte field and spills into `is_admin`, which becomes `0x414141`: nonzero, so the C library now thinks this user is an admin.

## Fix
Check the length against the destination before it crosses into C, and do the copy in Go, where cgo exposes the C array as a Go array with real bounds checks. Keep cgo code small and in one place so it's easy to review.
