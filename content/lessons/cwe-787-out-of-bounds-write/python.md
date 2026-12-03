# CWE-787
applicability: limited
context: ctypes (native buffer)

## Vulnerable
```python
import ctypes

record = ctypes.create_string_buffer(16)   # fixed 16-byte native buffer

def set_field(offset: int, value: bytes) -> None:
    # offset and value come from a parsed network message
>>>     ctypes.memmove(ctypes.addressof(record) + offset, value, len(value))
```

## Secure
```python
import ctypes

record = ctypes.create_string_buffer(16)

def set_field(offset: int, value: bytes) -> None:
+++     if offset < 0 or offset + len(value) > ctypes.sizeof(record):
+++         raise ValueError("field outside record")
    ctypes.memmove(ctypes.addressof(record) + offset, value, len(value))
```

## Why
`memmove` writes wherever you point it. An `offset` of 1000, or a long `value`, writes past the 16-byte buffer into unrelated process memory — Python's safety checks don't apply to raw addresses.

## Fix
Check that the whole write range `[offset, offset + len)` lies inside the buffer before touching memory. Where possible, stay in pure Python (`bytearray`, `memoryview`), which raises instead of corrupting memory.
