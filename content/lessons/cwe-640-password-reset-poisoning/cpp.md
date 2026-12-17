# CWE-640
applicability: native
context: Crow

## Vulnerable
```cpp
CROW_ROUTE(app, "/forgot-password").methods(crow::HTTPMethod::POST)
([&](const crow::request& req) {
    auto body = req.get_body_params();
    const char* email = body.get("email");
    if (auto user = email ? users.by_email(email) : std::nullopt) {
        std::string token = reset_tokens.issue(*user);  // RAND_bytes, single-use, 30 min
>>>         std::string link = "https://" + req.get_header_value("Host") + "/reset?token=" + token;
        mailer.send(user->email, "Reset your password", "Open " + link + " to choose a new password.");
    }
    crow::response res;
    res.moved("/forgot-password/sent");  // same page whether or not the account exists
    return res;
});
```

## Secure
```cpp
// Loaded once from configuration, e.g. "https://shop.example"; never from a request.
const std::string kPublicBaseUrl = config.at("public_base_url");

CROW_ROUTE(app, "/forgot-password").methods(crow::HTTPMethod::POST)
([&](const crow::request& req) {
    auto body = req.get_body_params();
    const char* email = body.get("email");
    if (auto user = email ? users.by_email(email) : std::nullopt) {
        std::string token = reset_tokens.issue(*user);  // RAND_bytes, single-use, 30 min (URL-safe)
+++         std::string link = kPublicBaseUrl + "/reset?token=" + token;
        mailer.send(user->email, "Reset your password", "Open " + link + " to choose a new password.");
    }
    crow::response res;
    res.moved("/forgot-password/sent");  // same page whether or not the account exists
    return res;
});
```

## Why
The link's host is copied from the `Host` request header. An attacker who requests a reset for someone else with `Host: evil.example` receives that person's token as soon as the emailed link is opened.

## Fix
The host part comes from a constant loaded from configuration at startup, so nothing in the request can change where the reset email points.
