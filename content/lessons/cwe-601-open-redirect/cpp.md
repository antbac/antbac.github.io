# CWE-601
applicability: native
context: Crow + SessionMiddleware

## Vulnerable
```cpp
CROW_ROUTE(app, "/login").methods(crow::HTTPMethod::POST)
([&](const crow::request& req) {
    auto body = req.get_body_params();
    auto user = authenticate(body.get("username"), body.get("password"));
    if (!user) return crow::response(401);
    app.get_context<Session>(req).set("user", user->name);

    const char* next = req.url_params.get("next");
    crow::response res;
>>>     res.moved(next ? next : "/");
    return res;
});
```

## Secure
```cpp
// Returns next only if it is a path on this site, otherwise "/".
std::string safe_next(const char* next) {
+++     if (!next || next[0] != '/' || next[1] == '/' || next[1] == '\\') return "/";
+++     for (const char* p = next; *p; ++p) {
+++         unsigned char c = static_cast<unsigned char>(*p);
+++         if (c == '\\' || c < 0x20 || c == 0x7f) return "/";   // browsers reinterpret these
+++     }
    return next;
}

CROW_ROUTE(app, "/login").methods(crow::HTTPMethod::POST)
([&](const crow::request& req) {
    auto body = req.get_body_params();
    auto user = authenticate(body.get("username"), body.get("password"));
    if (!user) return crow::response(401);
    app.get_context<Session>(req).set("user", user->name);

    crow::response res;
+++     res.moved(safe_next(req.url_params.get("next")));
    return res;
});
```

## Why
The `Location` header is copied straight from `?next=`, so a link to your real login page can end on `https://evil.example/login` or `//evil.example`.

## Fix
Only paths on this site are accepted: one leading `/`, then no second `/` or `\`, and no control characters. Anything else, including a missing parameter, goes to `/`. `moved` sends a 302, which browsers follow with a GET; Crow's `redirect` sends a 307, which would re-post the login form, password included, to the destination.
