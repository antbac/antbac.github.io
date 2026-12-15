# CWE-79
applicability: native
context: Browser DOM

## Vulnerable
```javascript
// https://example.com/welcome?name=...
const params = new URLSearchParams(location.search);
const name = params.get("name") ?? "guest";

>>> document.querySelector("#greeting").innerHTML = `Hello, ${name}!`;
```

## Secure
```javascript
const params = new URLSearchParams(location.search);
const name = params.get("name") ?? "guest";

+++ document.querySelector("#greeting").textContent = `Hello, ${name}!`;

// If you genuinely need to render user-provided HTML, sanitize it first:
// el.innerHTML = DOMPurify.sanitize(userHtml);
```

## Why
`innerHTML` parses the string as HTML. `?name=<img src=x onerror=alert(document.cookie)>` creates an image whose error handler runs the attacker's code — a DOM-based XSS that never touches your server.

## Fix
`textContent` inserts plain text; the browser never parses it as markup. Frameworks like React and Vue escape by default — the danger is their escape hatches (`dangerouslySetInnerHTML`, `v-html`).
