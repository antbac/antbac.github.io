# CWE-59
applicability: native
context: Flask route serving files from a project's Git checkout

## Vulnerable
```python
from pathlib import Path
from flask import send_from_directory

WORKSPACES = Path("/srv/workspaces")

@app.get("/projects/<int:project_id>/raw/<path:name>")
@login_required
def raw_file(project_id, name):
    project = require_member(project_id)
    # send_from_directory uses safe_join: no "..", no absolute paths
>>>     return send_from_directory(WORKSPACES / str(project.id), name)
```

## Secure
```python
from pathlib import Path
from flask import abort, send_file

WORKSPACES = Path("/srv/workspaces")

@app.get("/projects/<int:project_id>/raw/<path:name>")
@login_required
def raw_file(project_id, name):
    project = require_member(project_id)
    root = (WORKSPACES / str(project.id)).resolve()
+++     target = (root / name).resolve()  # follows every symlink in the path
+++     if not target.is_relative_to(root) or not target.is_file():
        abort(404)
    return send_file(target)
```

## Why
`send_from_directory` relies on Werkzeug's `safe_join`, which only checks the text of `name`; its documentation says it doesn't look at symlinks. A member who commits `docs/readme.md` as a link to `/proc/self/environ` and requests `/raw/docs/readme.md` gets the server's environment variables, secrets included.

## Fix
`Path.resolve()` asks the file system to follow every link and returns the real location, so `is_relative_to(root)` checks where the file actually is (an absolute `name` also fails it). Links that stay inside the workspace still work. An attacker who can change the checkout at the very moment of the request could still swap a link between the check and `send_file`, so update workspaces somewhere else and swap them in whole.
