# CWE-122
applicability: limited
context: WebAssembly string passing

## Vulnerable
```javascript
const { memory, alloc } = wasmInstance.exports;

function passString(str) {
>>>   const ptr = alloc(str.length);                    // counts UTF-16 code units
  const bytes = new TextEncoder().encode(str);          // UTF-8: up to 3 bytes per unit
>>>   new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
  return [ptr, bytes.length];
}
```

## Secure
```javascript
const { memory, alloc } = wasmInstance.exports;

function passString(str) {
  const bytes = new TextEncoder().encode(str);
+++   const ptr = alloc(bytes.length);                  // size from the encoded bytes
  new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
  return [ptr, bytes.length];
}
```

## Why
`str.length` counts UTF-16 code units, but UTF-8 needs up to 3 bytes for each. `"héllo"` is 5 units but 6 bytes, so every non-ASCII string overflows the WASM heap allocation into the next object.

## Fix
Compute the allocation size from the data you'll actually write. This exact bug class appears in hand-written WASM glue code.
