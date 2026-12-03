# CWE-77
applicability: native
context: subprocess (argument injection)

## Vulnerable
```python
import subprocess
import tempfile

@app.post("/import")
def import_repo():
    repo = request.json["repo_url"]
    dest = tempfile.mkdtemp()
>>>     subprocess.run(["git", "clone", repo, dest], check=True)
    return {"status": "imported"}
```

## Secure
```python
import re
import subprocess
import tempfile

REPO_URL = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+(\.git)?")

@app.post("/import")
def import_repo():
    repo = request.json["repo_url"]
+++     if not REPO_URL.fullmatch(repo):
+++         abort(400)
    dest = tempfile.mkdtemp()
+++     subprocess.run(["git", "clone", "--", repo, dest], check=True, timeout=120)
    return {"status": "imported"}
```

## Why
No shell is involved, yet `repo_url = "--upload-pack=touch /tmp/pwned"` is parsed by git as an *option*, which makes git run a command. That's argument injection — a form of CWE-77.

## Fix
Validate the value against a strict format (https URL on an allowed host) and put `--` before user data so git treats it as a positional argument.
