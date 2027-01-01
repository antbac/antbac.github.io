# CWE-121
applicability: limited
context: Recursive JSON processing

## Vulnerable
```python
def depth(node: dict) -> int:
    # node comes from user-supplied JSON
>>>     return 1 + max((depth(c) for c in node.get("children", [])), default=0)
```

## Secure
```python
MAX_DEPTH = 64

def depth(root: dict) -> int:
    best, stack = 0, [(root, 1)]
    while stack:                                  # explicit stack, no recursion
        node, d = stack.pop()
+++         if d > MAX_DEPTH:
+++             raise ValueError("document nested too deeply")
        best = max(best, d)
        stack.extend((c, d + 1) for c in node.get("children", []))
    return best
```

## Why
Python has no stack buffers to smash, but the call stack is still finite. Every nested `children` list costs this function two calls, one for `depth` and one for the generator inside `max`, so about 500 levels use up Python's default limit of 1,000. That's under 8 KB of JSON for a `RecursionError` and a failed request (closely related to CWE-674, uncontrolled recursion).

## Fix
Process attacker-shaped structures iteratively with an explicit, bounded stack, and reject inputs deeper than any legitimate document. `json.loads` has a limit of its own and raises `RecursionError` for extremely deep input before your code even runs, so catch that around the parsing and answer with a 400.
