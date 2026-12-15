# CWE-787
applicability: limited
context: Node.js Buffer pool

## Vulnerable
```javascript
// Small Buffers are carved out of one shared 8 KB pool (Buffer.poolSize)
const header = Buffer.allocUnsafe(16);

function setField(offset, bytes) {           // values come from a client message
>>>   const view = new Uint8Array(header.buffer, offset, bytes.length);
>>>   view.set(bytes);
}
```

## Secure
```javascript
const header = Buffer.alloc(16);              // zero-filled, not taken from the pool

function setField(offset, bytes) {
+++   if (!Number.isInteger(offset) || offset < 0 || offset + bytes.length > header.length) {
+++     throw new RangeError("field outside header");
+++   }
+++   header.set(bytes, offset);                  // relative to *this* Buffer, bounds-checked
}
```

## Why
`header.buffer` is not the 16-byte Buffer — it's the whole shared 8 KB pool, and offsets into it ignore `header.byteOffset`. Writes land in *other* Buffers that happen to live in the same pool (other requests' data), with no error.

## Fix
Write through the Buffer itself and validate offset + length: `buf.set()` throws `RangeError` past the end (a plain out-of-range index write like `buf[99] = x` is silently ignored — no corruption, but no error either). If you need the underlying `ArrayBuffer`, always add `buf.byteOffset` and limit to `buf.length`.
