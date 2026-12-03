---
id: javascript
name: JavaScript
ext: js
order: 2
frameworks: Node.js, Express, browser DOM, WebAssembly
memoryNote: JavaScript engines check bounds and collect garbage, so you can't corrupt V8's memory from normal code. The memory weaknesses come back through shared/pooled buffers, uninitialized Buffers, object pools and WebAssembly linear memory — which is what these examples show.
---
