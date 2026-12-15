# CWE-121
applicability: limited
context: Recursive JSON processing

## Vulnerable
```javascript
function countNodes(node) {
>>>   return 1 + (node.children ?? []).reduce((n, child) => n + countNodes(child), 0);
}

app.post("/tree", express.json(), (req, res) => {
  res.json({ count: countNodes(req.body) });
});
```

## Secure
```javascript
const MAX_DEPTH = 64;

function countNodes(root) {
  let count = 0;
  const stack = [[root, 1]];
  while (stack.length) {                           // explicit stack, no recursion
    const [node, depth] = stack.pop();
+++     if (depth > MAX_DEPTH) throw new RangeError("document nested too deeply");
    count++;
    for (const child of node.children ?? []) stack.push([child, depth + 1]);
  }
  return count;
}

app.post("/tree", express.json({ limit: "100kb" }), (req, res) => {
  try { res.json({ count: countNodes(req.body) }); }
  catch { res.sendStatus(400); }
});
```

## Why
JS has no stack buffers to smash, but deep recursion on attacker-shaped data throws `RangeError: Maximum call stack size exceeded`, which can crash workers (closely related to CWE-674).

## Fix
Walk untrusted structures iteratively with a depth limit, and cap the request body size.
