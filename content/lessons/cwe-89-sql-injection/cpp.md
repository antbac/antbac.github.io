# CWE-89
applicability: native
context: SQLite C API

## Vulnerable
```c
int find_user(sqlite3 *db, const char *username) {
    char sql[512];
>>>     snprintf(sql, sizeof sql,
>>>              "SELECT id, email FROM users WHERE username = '%s'", username);
    return sqlite3_exec(db, sql, print_row, NULL, NULL);
}
```

## Secure
```c
int find_user(sqlite3 *db, const char *username) {
    sqlite3_stmt *stmt;
+++     int rc = sqlite3_prepare_v2(db,
+++         "SELECT id, email FROM users WHERE username = ?1", -1, &stmt, NULL);
    if (rc != SQLITE_OK) return rc;
+++     sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        printf("%d %s\n", sqlite3_column_int(stmt, 0),
               (const char *)sqlite3_column_text(stmt, 1));
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? SQLITE_OK : rc;
}
```

## Why
`snprintf` prevents a buffer overflow but not SQL injection: `x' OR '1'='1` changes the query. `sqlite3_exec` even runs multiple statements, so `'; DROP TABLE users; --` works too.

## Fix
Prepare the statement once with a placeholder and bind the value; SQLite never parses bound values as SQL.
