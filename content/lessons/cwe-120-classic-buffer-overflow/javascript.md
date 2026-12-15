# CWE-120
applicability: limited
context: WebAssembly linear memory

## Vulnerable
```javascript
const { memory, alloc } = wasmInstance.exports;
const NAME_SIZE = 64;
const namePtr = alloc(NAME_SIZE);              // 64-byte buffer inside WASM memory

function storeName(name) {
  const bytes = new TextEncoder().encode(name);
>>>   new Uint8Array(memory.buffer, namePtr, bytes.length).set(bytes);
}
```

## Secure
```javascript
const { memory, alloc } = wasmInstance.exports;
const NAME_SIZE = 64;
const namePtr = alloc(NAME_SIZE);

function storeName(name) {
  const bytes = new TextEncoder().encode(name);
+++   if (bytes.length >= NAME_SIZE) throw new RangeError("name too long");
+++   const field = new Uint8Array(memory.buffer, namePtr, NAME_SIZE);
+++   field.fill(0);
+++   field.set(bytes);                            // field has the real size: bounds-checked
}
```

## Why
WebAssembly memory is one big array. The view is sized from the *input*, not from the buffer, so a long name silently overwrites whatever the WASM module stored after the 64 bytes — the same bug as `strcpy` in C, now in JavaScript.

## Fix
Size views by the destination buffer and check the input length first; then `set` throws instead of overflowing.
