# CWE-79
applicability: native
context: Flask

## Vulnerable
```python
from flask import Flask, request

app = Flask(__name__)

@app.get("/greet")
def greet():
    name = request.args.get("name", "")
>>>     return f"<h1>Hello, {name}!</h1>"
```

## Secure
```python
from flask import Flask, request, render_template
from markupsafe import escape

app = Flask(__name__)

@app.get("/greet")
def greet():
    name = request.args.get("name", "")
+++     return f"<h1>Hello, {escape(name)}!</h1>"

# Even better: let Jinja2 auto-escape for you
@app.get("/greet2")
def greet2():
+++     return render_template("greet.html", name=request.args.get("name", ""))
```

## Why
The f-string drops `name` straight into HTML. Visiting `/greet?name=<img src=x onerror=alert(document.cookie)>` makes the browser execute the attacker's JavaScript.

## Fix
`markupsafe.escape` turns `<`, `>`, `&`, `"` and `'` into HTML entities so the payload is shown as text. Jinja2 templates (`.html` files) do this automatically — avoid `|safe` and `Markup()` on user data.
