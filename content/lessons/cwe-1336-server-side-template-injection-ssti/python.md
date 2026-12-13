# CWE-1336
applicability: native
context: Flask custom 404 page (Jinja2)

## Vulnerable
```python
from flask import request, render_template_string

@app.errorhandler(404)
def not_found(error):
>>>     page = f"<h1>Page not found</h1><p>Nothing lives at {request.path}</p>"
>>>     return render_template_string(page), 404
```

## Secure
```python
from flask import request, render_template_string

+++ NOT_FOUND = "<h1>Page not found</h1><p>Nothing lives at {{ path }}</p>"

@app.errorhandler(404)
def not_found(error):
+++     return render_template_string(NOT_FOUND, path=request.path), 404
```

## Why
The f-string pastes the URL path into the template source before Jinja2 sees it. Requesting `/{{7*7}}` shows `49`, and `/{{cycler.__init__.__globals__.os.popen('id').read()}}` runs a shell command on the server.

## Fix
The template is a constant and the path is passed as a variable, so Jinja2 never parses it as template code. Flask autoescapes the value as well, which also prevents XSS. A real app would keep the template in `templates/404.html` and use `render_template`.
