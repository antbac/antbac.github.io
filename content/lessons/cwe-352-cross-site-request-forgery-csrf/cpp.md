# CWE-352
applicability: native
context: Crow + SessionMiddleware

## Vulnerable
```cpp
CROW_ROUTE(app, "/account/email").methods(crow::HTTPMethod::POST)
([&](const crow::request& req) {
    auto& session = app.get_context<Session>(req);
    auto user = session.get("user", "");
    if (user.empty()) return crow::response(401);
>>>     db_set_email(user, req.get_body_params().get("email"));
    return crow::response(200);
});
```

## Secure
```cpp
#include <openssl/crypto.h>   // CRYPTO_memcmp: constant-time comparison

CROW_ROUTE(app, "/account/email").methods(crow::HTTPMethod::POST)
([&](const crow::request& req) {
    auto& session = app.get_context<Session>(req);
    auto user = session.get("user", "");
    if (user.empty()) return crow::response(401);

    auto body = req.get_body_params();
    std::string expected = session.get("csrf", "");      // random token stored at login
    const char* sent = body.get("csrf");
+++     if (expected.empty() || !sent || std::strlen(sent) != expected.size() ||
+++         CRYPTO_memcmp(sent, expected.data(), expected.size()) != 0) {
+++         return crow::response(403);
+++     }
    db_set_email(user, body.get("email"));
    return crow::response(200);
});
// Also issue the session cookie with SameSite=Lax; Secure; HttpOnly.
```

## Why
The handler trusts the session cookie alone. A form on another website can POST here, and the browser attaches the victim's cookie.

## Fix
Require a per-session secret token in every state-changing request and compare it in constant time; add `SameSite` to the session cookie.
