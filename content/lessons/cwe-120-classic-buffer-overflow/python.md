# CWE-120
applicability: limited
context: ctypes

## Vulnerable
```python
import ctypes

name_buf = ctypes.create_string_buffer(32)

def set_name(name: bytes) -> None:
>>>     ctypes.memmove(name_buf, name, len(name))
```

## Secure
```python
import ctypes

name_buf = ctypes.create_string_buffer(32)

def set_name(name: bytes) -> None:
+++     if len(name) >= ctypes.sizeof(name_buf):     # leave room for the NUL
+++         raise ValueError("name too long")
+++     name_buf.value = name    # ctypes also checks the size here
```

## Why
`memmove` copies `len(name)` bytes no matter how big the destination is. A 100-byte name overflows the 32-byte buffer.

## Fix
Compare the input length to the destination size before copying. Assigning to `.value` uses ctypes' own size check, which raises `ValueError` instead of overflowing.
