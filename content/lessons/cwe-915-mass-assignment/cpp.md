# CWE-915
applicability: native
context: Crow web framework

## Vulnerable
```cpp
struct Field { const char *name; std::string User::*member; };

static const Field USER_FIELDS[] = {          // also used to load rows from the DB
    {"display_name", &User::display_name},
    {"bio",          &User::bio},
    {"role",         &User::role},
};

void apply_update(User &u, const crow::json::rvalue &body) {
    for (const auto &kv : body)
        for (const auto &f : USER_FIELDS)
>>>             if (kv.key() == f.name)
>>>                 u.*(f.member) = kv.s();
}
```

## Secure
```cpp
struct Field { const char *name; std::string User::*member; bool user_editable; };

static const Field USER_FIELDS[] = {
    {"display_name", &User::display_name, true},
    {"bio",          &User::bio,          true},
+++     {"role",         &User::role,         false},   // admin API only
};

bool apply_update(User &u, const crow::json::rvalue &body) {
    for (const auto &kv : body) {                       // validate everything first...
        const Field *f = find_field(USER_FIELDS, kv.key());
+++         if (!f || !f->user_editable) return false;      // caller responds 400
    }
    for (const auto &kv : body)                         // ...then write
        u.*(find_field(USER_FIELDS, kv.key())->member) = kv.s();
    return true;
}
```

## Why
The field table describes *every* column so it can be reused for loading users from the database, and the update handler reuses it too. Any key that matches a column is written, so `{"role": "admin"}` in the profile request is accepted. Generic "apply these key/value pairs" code is the C++ version of `setattr` in a loop.

## Fix
Each field records whether a user may change it, and the update refuses the whole request if any key is unknown or not editable. Role changes go through a separate admin-only endpoint. Validate everything before writing anything, so a rejected request leaves `u` unchanged.
