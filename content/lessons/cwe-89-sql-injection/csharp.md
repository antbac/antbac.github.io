# CWE-89
applicability: native
context: EF Core

## Vulnerable
```csharp
app.MapGet("/users", (AppDb db, string username) =>
>>>     db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Username = '{username}'").ToList());
```

## Secure
```csharp
app.MapGet("/users", (AppDb db, string username) =>
+++     db.Users.FromSql($"SELECT * FROM Users WHERE Username = {username}").ToList());

// Or simply use LINQ:  db.Users.Where(u => u.Username == username).ToList()
```

## Why
`FromSqlRaw` receives an already-built string, so `' OR 1=1 --` becomes SQL. The two lines look almost identical — which is why this bug is so easy to write.

## Fix
`FromSql` (EF Core 7+) takes a `FormattableString` and turns each `{value}` into a real SQL parameter. With ADO.NET, use `SqlCommand.Parameters.AddWithValue` or Dapper parameters.
