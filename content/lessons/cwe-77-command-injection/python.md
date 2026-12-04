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
No shell is involved, yet `repo_url = "--upload-pack=touch /tmp/pwned"` is parsed by git as an *option*, naming a program for git to run in place of `git-upload-pack`. That's argument injection — a form of CWE-77. In this exact call git then reads `dest` as the repository and stops, because the new empty directory isn't one, but the same option runs the named program as soon as git is given a local repository to clone from. Don't rely on argument order to save you: an option you didn't intend to pass is already the bug.

## Fix
Validate the value against a strict format (https URL on an allowed host) and put `--` before user data so git treats it as a positional argument.
