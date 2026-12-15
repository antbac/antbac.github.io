# CWE-89
applicability: native
context: Express + node-postgres (pg)

## Vulnerable
```javascript
app.get("/users", async (req, res) => {
>>>   const sql = `SELECT id, email FROM users WHERE username = '${req.query.username}'`;
>>>   const { rows } = await pool.query(sql);
  res.json(rows);
});
```

## Secure
```javascript
app.get("/users", async (req, res) => {
+++   const { rows } = await pool.query(
+++     "SELECT id, email FROM users WHERE username = $1",
+++     [String(req.query.username ?? "")],
+++   );
  res.json(rows);
});
```

## Why
Template literals are just string concatenation. `?username=' OR '1'='1` turns the WHERE clause into a condition that's always true and dumps every user.

## Fix
Pass values as parameters (`$1`, `$2` in pg; `?` in mysql2). The driver sends them separately from the SQL text. `String(...)` also stops Express from handing you an array or object from `?username[]=...`.
