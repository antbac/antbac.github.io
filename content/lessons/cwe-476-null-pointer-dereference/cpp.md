# CWE-476
applicability: native
context: Crow query parameters

## Vulnerable
```cpp
CROW_ROUTE(app, "/search")([](const crow::request& req) {
>>>     std::string term = req.url_params.get("q");     // nullptr if ?q= is missing
    return crow::response(search(term));
});
```

## Secure
```cpp
CROW_ROUTE(app, "/search")([](const crow::request& req) {
+++     const char* q = req.url_params.get("q");
+++     if (q == nullptr) return crow::response(400, "missing q");
    return crow::response(search(q));
});
```

## Why
`get()` returns `nullptr` when the parameter is absent, and constructing `std::string` from `nullptr` is undefined behaviour — typically a segfault that kills the whole server process. The same applies to unchecked `malloc`, `getenv` and `strchr` results.

## Fix
Check every pointer that can be null before use. In modern C++, prefer APIs that return `std::optional` or references.
