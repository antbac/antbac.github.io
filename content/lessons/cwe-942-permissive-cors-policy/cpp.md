# CWE-942
applicability: native
context: Crow middleware

## Vulnerable
```cpp
static const std::set<std::string> kAllowedOrigins = {
    "https://app.example.com",
>>>     "null",   // so the HTML test page opened from disk can call the API
};

struct Cors {
    struct context {};
    void before_handle(crow::request&, crow::response&, context&) {}
    void after_handle(crow::request& req, crow::response& res, context&) {
        std::string origin = req.get_header_value("Origin");
        if (kAllowedOrigins.count(origin)) {
            res.set_header("Access-Control-Allow-Origin", origin);
            res.set_header("Access-Control-Allow-Credentials", "true");
        }
        res.add_header("Vary", "Origin");
    }
};
```

## Secure
```cpp
static const std::set<std::string> kAllowedOrigins = {
+++     "https://app.example.com",   // real, https origins only; never "null"
};

struct Cors {
    struct context {};
    void before_handle(crow::request&, crow::response&, context&) {}
    void after_handle(crow::request& req, crow::response& res, context&) {
        std::string origin = req.get_header_value("Origin");
        if (kAllowedOrigins.count(origin)) {
            res.set_header("Access-Control-Allow-Origin", origin);
            res.set_header("Access-Control-Allow-Credentials", "true");
        }
        res.add_header("Vary", "Origin");
    }
};
// For local testing, serve the page from http://localhost and allow it only in dev builds.
```

## Why
Local files send `Origin: null`, but so does any web page that runs its script inside `<iframe sandbox="allow-scripts">`. Trusting `null` with credentials lets every website read the API as the logged-in user.

## Fix
Only list real `https://` origins. Local files and sandboxed pages all send the same `null`, so a trusted test page can never be told apart from an attacker's page and `null` must not be trusted.
