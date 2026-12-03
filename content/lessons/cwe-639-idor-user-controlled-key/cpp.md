# CWE-639
applicability: native
context: SQLite C API

## Vulnerable
```c
int load_invoice(sqlite3 *db, int user_id, int invoice_id, struct invoice *out) {
    sqlite3_stmt *st;
>>>     sqlite3_prepare_v2(db, "SELECT amount, note FROM invoices WHERE id = ?1", -1, &st, NULL);
    sqlite3_bind_int(st, 1, invoice_id);
    int rc = read_invoice_row(st, out);
    sqlite3_finalize(st);
    return rc;
}
```

## Secure
```c
int load_invoice(sqlite3 *db, int user_id, int invoice_id, struct invoice *out) {
    sqlite3_stmt *st;
+++     sqlite3_prepare_v2(db,
+++         "SELECT amount, note FROM invoices WHERE id = ?1 AND owner_id = ?2", -1, &st, NULL);
    sqlite3_bind_int(st, 1, invoice_id);
+++     sqlite3_bind_int(st, 2, user_id);
    int rc = read_invoice_row(st, out);
    sqlite3_finalize(st);
    return rc;
}
```

## Why
The query is safely parameterized (no SQL injection) but it never uses `user_id`, so any user can load any invoice by guessing IDs.

## Fix
Make ownership part of the query, so records belonging to other users are never returned.
