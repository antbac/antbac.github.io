# CWE-1385
applicability: native
context: Crow WebSocket route

## Vulnerable
```cpp
CROW_WEBSOCKET_ROUTE(app, "/ws/metrics")
    .onaccept([&](const crow::request& req, void** userdata) {
        auto user = sessions.find_by_cookie(req.get_header_value("Cookie"));
        if (!user) return false;
>>>         *userdata = user.release();   // accepted on the cookie alone
        return true;
    })
    .onmessage([&](crow::websocket::connection& conn, const std::string& data, bool) {
        auto* user = static_cast<User*>(conn.userdata());
        conn.send_text(metrics.query(*user, data));
    });
```

## Secure
```cpp
+++ static const std::set<std::string> kAllowedOrigins = {"https://dash.example.com"};

CROW_WEBSOCKET_ROUTE(app, "/ws/metrics")
    .onaccept([&](const crow::request& req, void** userdata) {
+++         if (!kAllowedOrigins.count(req.get_header_value("Origin")))
+++             return false;   // handshake refused
        auto user = sessions.find_by_cookie(req.get_header_value("Cookie"));
        if (!user) return false;
        *userdata = user.release();
        return true;
    })
    .onmessage([&](crow::websocket::connection& conn, const std::string& data, bool) {
        auto* user = static_cast<User*>(conn.userdata());
        conn.send_text(metrics.query(*user, data));
    });
```

## Why
`onaccept` decides whether the handshake succeeds, and it only checks the session cookie, which the browser also sends when another website opens the socket. That site can then query the dashboard's metrics as the logged-in user.

## Fix
The handshake is refused unless the `Origin` is exactly the dashboard's origin. `std::set::count` is an exact match, so no prefix, suffix or `null` trick gets through.
