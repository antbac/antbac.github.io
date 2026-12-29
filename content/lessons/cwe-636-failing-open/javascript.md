# CWE-636
applicability: native
context: Express + node-postgres (project_id is an integer column)

## Vulnerable
```javascript
async function requireMember(req, res, next) {
  try {
    const { rows } = await pool.query(
      "SELECT 1 FROM members WHERE project_id = $1 AND user_id = $2",
      [req.params.id, req.user.id]);
    if (rows.length === 0) return res.sendStatus(403);
  } catch (err) {
>>>     console.error("membership check failed", err);
  }
  next();
}

app.get("/projects/:id/files", requireMember, async (req, res) => {
  res.json(await listFiles(parseInt(req.params.id, 10)));
});
```

## Secure
```javascript
async function requireMember(req, res, next) {
  try {
    const { rows } = await pool.query(
      "SELECT 1 FROM members WHERE project_id = $1 AND user_id = $2",
      [req.params.id, req.user.id]);
    if (rows.length === 0) return res.sendStatus(403);
  } catch (err) {
+++     return next(err);
  }
  next();
}

app.get("/projects/:id/files", requireMember, async (req, res) => {
  res.json(await listFiles(parseInt(req.params.id, 10)));
});
```

## Why
The `catch` block logs the error and ends, so the program goes on to `next()`, exactly as it does for a real member. And the error takes one extra letter to cause: for `/projects/42x/files`, PostgreSQL refuses to read `42x` as an integer and the query throws. The route handler is less strict, because `parseInt("42x", 10)` is `42`, so the stranger gets the files of project 42.

## Fix
`return next(err)` leaves the function and hands the error to Express, which skips the route and answers with a `500`. The plain `next()` is now reached only after a query that worked and found a membership. Checking early that `:id` is a number is a good addition, but it only removes this one cause: a timeout in the membership query would still have opened the door.
