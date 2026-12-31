# CWE-307
applicability: native
context: Flask + sqlite3 (login with an emailed six-digit code; code_hash is an HMAC made with a server key)

## Vulnerable
```python
@app.post("/login/code")
def check_code():
    email = request.form["email"]
    row = db.execute(
>>>         "SELECT code_hash FROM login_codes WHERE email = ? AND expires_at > ?",
        (email, time.time())).fetchone()
    if row is None or not hmac.compare_digest(row[0], code_hash(request.form["code"])):
        abort(401)
    db.execute("DELETE FROM login_codes WHERE email = ?", (email,))
    db.commit()
    return start_session(email)
```

## Secure
```python
@app.post("/login/code")
def check_code():
    email = request.form["email"]
    row = db.execute(
+++         "UPDATE login_codes SET attempts = attempts + 1 "
+++         "WHERE email = ? AND expires_at > ? AND attempts < 5 RETURNING code_hash",
        (email, time.time())).fetchone()
+++     db.commit()
    if row is None or not hmac.compare_digest(row[0], code_hash(request.form["code"])):
        abort(401)
    db.execute("DELETE FROM login_codes WHERE email = ?", (email,))
    db.commit()
    return start_session(email)
```

## Why
The code expires and works only once, and it is compared safely. But a wrong guess costs nothing: the row stays as it was, and the next request may try again. At 500 guesses per second, an attacker gets through 300,000 of the million possible codes before the 10 minutes are over.

## Fix
One statement now does three things: it finds the code, uses up a try, and refuses if five have been used. It is committed *before* the comparison, so parallel requests can't share a try. After five tries even the correct code is refused, and the user has to ask for a new one. That request needs a limit too (a few per hour for each address), otherwise every new code brings five new tries.
