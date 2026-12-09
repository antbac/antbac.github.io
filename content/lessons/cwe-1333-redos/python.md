# CWE-1333
applicability: native
context: Flask + re

## Vulnerable
```python
import re

>>> DISPLAY_NAME = re.compile(r"^([a-zA-Z0-9]+\s?)*$")

@app.post("/profile")
def update_profile():
    name = request.form["display_name"]
>>>     if not DISPLAY_NAME.match(name):
        abort(400, "Letters, digits and spaces only")
    current_user.display_name = name
    db.session.commit()
    return "", 204
```

## Secure
```python
import re

+++ DISPLAY_NAME = re.compile(r"[a-zA-Z0-9]+(?: [a-zA-Z0-9]+)*")
MAX_NAME = 40

@app.post("/profile")
def update_profile():
    name = request.form["display_name"]
+++     if len(name) > MAX_NAME or not DISPLAY_NAME.fullmatch(name):
        abort(400, "Letters, digits and single spaces only")
    current_user.display_name = name
    db.session.commit()
    return "", 204
```

## Why
`([a-zA-Z0-9]+\s?)*` nests a `+` inside a `*` with an optional separator, so a run of letters can be split between repetitions in exponentially many ways. A name of 30 letters followed by `!` makes every split fail, and the worker spends minutes trying them all. The input length is checked nowhere.

## Fix
In `[a-zA-Z0-9]+(?: [a-zA-Z0-9]+)*` every repetition must start with a space, so there is only one way to match, and the time grows linearly. The length check runs first and bounds the work anyway. `fullmatch` replaces the `^…$` anchors. For patterns you can't make unambiguous, Python 3.11+ has possessive quantifiers and atomic groups, and the `google-re2` package offers a linear-time engine.
