# CWE-434
applicability: native
context: Crow web framework

## Vulnerable
```cpp
CROW_ROUTE(app, "/upload").methods(crow::HTTPMethod::PUT)
([](const crow::request& req) {
>>>     std::ofstream out("www/uploads/" + req.get_header_value("X-Filename"), std::ios::binary);
    out << req.body;
    return crow::response(201);
});
```

## Secure
```cpp
std::string random_hex(std::size_t bytes) {
    unsigned char buf[32];
    RAND_bytes(buf, static_cast<int>(bytes));     // OpenSSL CSPRNG
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < bytes; ++i) { out += hex[buf[i] >> 4]; out += hex[buf[i] & 15]; }
    return out;
}

CROW_ROUTE(app, "/upload").methods(crow::HTTPMethod::PUT)
([](const crow::request& req) {
    const std::string& body = req.body;
+++     if (body.size() > 2'000'000) return crow::response(413);
+++     std::string ext;
+++     if (body.rfind("\x89PNG\r\n\x1a\n", 0) == 0)  ext = ".png";
+++     else if (body.rfind("\xFF\xD8\xFF", 0) == 0)  ext = ".jpg";
+++     else return crow::response(415);              // type decided by content, not by client
+++     std::ofstream out("/srv/app/uploads/" + random_hex(16) + ext, std::ios::binary);
    out << body;
    return crow::response(201);
});
```

## Why
The client picks both the file name and the type. A `.html` file served from `www/` becomes stored XSS, a CGI/PHP-enabled directory makes it code execution, and `X-Filename: ../index.html` overwrites site files.

## Fix
Determine the type from the content against an allow-list, generate a random name, cap the size, and store outside the web root.
