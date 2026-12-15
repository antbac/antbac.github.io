# CWE-125
applicability: limited
context: Node.js net socket + Buffer.allocUnsafe

## Vulnerable
```javascript
socket.on("data", (packet) => {
  const claimed = packet.readUInt16BE(0);       // length field from the sender
>>>   const reply = Buffer.allocUnsafe(claimed);    // uninitialized memory
  packet.copy(reply, 0, 2);                     // only copies what was really sent
>>>   socket.write(reply);                          // the rest is old heap contents
});
```

## Secure
```javascript
socket.on("data", (packet) => {
  if (packet.length < 2) return socket.destroy();
  const claimed = packet.readUInt16BE(0);
+++   if (claimed > packet.length - 2) return socket.destroy();
+++   socket.write(packet.subarray(2, 2 + claimed));   // never beyond the real data
});
```

## Why
`allocUnsafe` skips zero-filling for speed, so the Buffer contains whatever was in memory before — other connections' data, tokens, keys. Trusting the attacker's length field leaks it, Heartbleed-style.

## Fix
Validate the claimed length against the bytes actually received, and use `Buffer.alloc` (zero-filled) whenever a buffer might leave the process. (Strictly, leaking an uninitialized Buffer is CWE-908 rather than a true out-of-bounds read, which plain JavaScript can't perform. Also note that a TCP `data` event is a chunk of a byte stream, not one message — real code must buffer until a whole frame has arrived.)
