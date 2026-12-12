# CWE-362
applicability: native
context: Flask + sqlite3 single-use coupon

## Vulnerable
```python
@app.post("/coupons/redeem")
@login_required
def redeem_coupon():
    code = request.json["code"]
    row = db.execute("SELECT id, used FROM coupons WHERE code = ?", (code,)).fetchone()
>>>     if row is None or row["used"]:
        abort(409, "Coupon invalid or already used")
    add_credit(g.user.id, COUPON_VALUE)
>>>     db.execute("UPDATE coupons SET used = 1, used_by = ? WHERE id = ?", (g.user.id, row["id"]))
    db.commit()
    return {"credited": COUPON_VALUE}
```

## Secure
```python
@app.post("/coupons/redeem")
@login_required
def redeem_coupon():
    code = request.json["code"]
+++     cur = db.execute(
+++         "UPDATE coupons SET used = 1, used_by = ? WHERE code = ? AND used = 0",
+++         (g.user.id, code),
+++     )
+++     if cur.rowcount != 1:
        db.rollback()
        abort(409, "Coupon invalid or already used")
    add_credit(g.user.id, COUPON_VALUE)
    db.commit()
    return {"credited": COUPON_VALUE}
```

## Why
The `SELECT` check and the `UPDATE` that marks the coupon used are separate statements, and `add_credit` runs in between. Twenty redeem requests sent in one packet can all read `used = 0` before any of them writes `1`, so the attacker is credited twenty times for one coupon.

## Fix
The conditional `UPDATE … WHERE used = 0` checks and claims the coupon in one atomic statement. Only one request can change the row; every other request sees `rowcount == 0` and is refused. Crediting happens in the same transaction, after the claim succeeds.
