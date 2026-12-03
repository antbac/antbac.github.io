# CWE-122
applicability: limited
context: ctypes (heap allocation)

## Vulnerable
```python
import ctypes

def to_c_string(data: bytes) -> ctypes.Array:
>>>     buf = ctypes.create_string_buffer(len(data))          # no room for NUL
>>>     ctypes.memmove(buf, data + b"\x00", len(data) + 1)    # writes 1 byte too many
    return buf
```

## Secure
```python
import ctypes

def to_c_string(data: bytes) -> ctypes.Array:
+++     return ctypes.create_string_buffer(data)   # allocates len(data) + 1 and adds NUL
```

## Why
The allocation is one byte short of what's copied into it — a classic off-by-one heap overflow that corrupts allocator metadata or the next object.

## Fix
Let ctypes size the buffer from the data itself, or compute sizes explicitly including the terminator and check them before `memmove`.
