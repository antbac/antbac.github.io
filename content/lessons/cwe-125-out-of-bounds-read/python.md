# CWE-125
applicability: limited
context: ctypes (native read)

## Vulnerable
```python
import ctypes

def read_payload(packet: bytes) -> bytes:
    buf = ctypes.create_string_buffer(packet, len(packet))
    claimed = int.from_bytes(packet[:2], "big")   # length field from the sender
>>>     return ctypes.string_at(ctypes.addressof(buf) + 2, claimed)
```

## Secure
```python
def read_payload(packet: bytes) -> bytes:
    claimed = int.from_bytes(packet[:2], "big")
+++     if claimed > len(packet) - 2:
+++         raise ValueError("length field exceeds packet size")
+++     return packet[2:2 + claimed]   # slicing can never read out of bounds
```

## Why
The sender controls `claimed`. A 3-byte packet that claims 65,535 bytes makes `string_at` copy 64 KB of adjacent process memory — the Heartbleed pattern.

## Fix
Validate the claimed length against the bytes actually received, and prefer Python slicing, which is bounds-checked.
