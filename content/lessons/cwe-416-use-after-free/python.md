# CWE-416
applicability: limited
context: ctypes + native library

## Vulnerable
```python
import ctypes

lib = ctypes.CDLL("./libparser.so")

def make_request(data: bytes) -> int:
    buf = ctypes.create_string_buffer(data)
>>>     return ctypes.addressof(buf)   # only a raw integer escapes

addr = make_request(payload)          # buf has been garbage-collected here
>>> lib.parse(ctypes.c_void_p(addr), len(payload))
```

## Secure
```python
import ctypes

lib = ctypes.CDLL("./libparser.so")

def make_request(data: bytes) -> ctypes.Array:
    return ctypes.create_string_buffer(data)

+++ buf = make_request(payload)          # keep a reference to the buffer object
+++ lib.parse(buf, len(payload))         # ctypes passes it as a pointer and keeps it alive
```

## Why
The address is just an integer; it doesn't keep the buffer alive. When the function returns, Python frees the buffer, and `lib.parse` reads memory that may already hold other data.

## Fix
Pass ctypes objects (not raw addresses) and hold a Python reference for as long as native code may use the memory.
