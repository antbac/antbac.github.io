# CWE-862
applicability: native
context: Crow web framework

## Vulnerable
```cpp
CROW_ROUTE(app, "/api/users/<int>").methods(crow::HTTPMethod::DELETE)
([&](const crow::request& req, int id) {
    if (!current_user(req)) return crow::response(401);
>>>     db_delete_user(id);
    return crow::response(204);
});
```

## Secure
```cpp
CROW_ROUTE(app, "/api/users/<int>").methods(crow::HTTPMethod::DELETE)
([&](const crow::request& req, int id) {
    auto user = current_user(req);
    if (!user) return crow::response(401);
+++     if (!user->has_role("admin")) return crow::response(403);
    db_delete_user(id);
    return crow::response(204);
});
```

## Why
The handler verifies the caller is logged in but never checks permissions, so every user can delete every account.

## Fix
Check the specific permission on the server for each privileged operation, ideally in a shared helper or middleware.
