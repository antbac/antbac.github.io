# CWE-94
applicability: native
context: Flask JSON API

## Vulnerable
```python
@app.post("/calc")
def calc():
    expr = request.json["expression"]
>>>     return {"result": eval(expr)}
```

## Secure
```python
import ast
import operator

OPS = {ast.Add: operator.add, ast.Sub: operator.sub,
       ast.Mult: operator.mul, ast.Div: operator.truediv,
       ast.USub: operator.neg}

def evaluate(node):
    if isinstance(node, ast.Expression):
        return evaluate(node.body)
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return OPS[type(node.op)](evaluate(node.left), evaluate(node.right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in OPS:
        return OPS[type(node.op)](evaluate(node.operand))
+++     raise ValueError("unsupported expression")

@app.post("/calc")
def calc():
    expr = request.json["expression"]
    if len(expr) > 200:
        abort(400)
+++     return {"result": evaluate(ast.parse(expr, mode="eval"))}
```

## Why
`eval` runs any Python expression: `__import__('os').system('id')` executes a command on the server.

## Fix
Parse the input into a syntax tree and evaluate only the node types you allow (numbers and four operators). Anything else — names, calls, attributes — is rejected.
