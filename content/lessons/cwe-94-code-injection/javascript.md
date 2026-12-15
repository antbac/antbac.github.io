# CWE-94
applicability: native
context: Express JSON API

## Vulnerable
```javascript
app.post("/calc", express.json(), (req, res) => {
>>>   const result = eval(req.body.expression);
  res.json({ result });
});
```

## Secure
```javascript
// A tiny recursive-descent parser: numbers, + - * / and parentheses only
function calculate(src) {
  const tokens = src.match(/\d+(?:\.\d+)?|[-+*/()]|\S/g) ?? [];
  let i = 0;
  const peek = () => tokens[i];
  const next = () => tokens[i++];

  function primary() {
    const t = next();
    if (t === "(") { const v = expr(); if (next() !== ")") throw new Error("expected )"); return v; }
    if (t === "-") return -primary();
    if (/^\d/.test(t ?? "")) return Number(t);
+++     throw new Error(`unexpected token: ${t}`);
  }
  function term() {
    let v = primary();
    while (peek() === "*" || peek() === "/") v = next() === "*" ? v * primary() : v / primary();
    return v;
  }
  function expr() {
    let v = term();
    while (peek() === "+" || peek() === "-") v = next() === "+" ? v + term() : v - term();
    return v;
  }

  const value = expr();
  if (i !== tokens.length) throw new Error("unexpected trailing input");
  return value;
}

app.post("/calc", express.json(), (req, res) => {
  const src = String(req.body.expression ?? "");
  if (src.length > 200) return res.sendStatus(400);
  try {
+++     res.json({ result: calculate(src) });
  } catch {
    res.sendStatus(400);
  }
});
```

## Why
`eval` executes arbitrary JavaScript with full Node privileges: `require('child_process').execSync('id').toString()` runs a shell command. `new Function(...)` and `vm.runInNewContext` are equally unsafe for untrusted code.

## Fix
Write (or use) a parser whose grammar can only express arithmetic. Unknown tokens are rejected instead of executed.
