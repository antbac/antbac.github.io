# CWE-79
applicability: native
context: Crow web framework

## Vulnerable
```cpp
CROW_ROUTE(app, "/greet")([](const crow::request& req) {
    const char* name = req.url_params.get("name");
>>>     std::string html = "<h1>Hello, " + std::string(name ? name : "") + "!</h1>";
    return crow::response(html);
});
```

## Secure
```cpp
std::string html_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        switch (c) {
            case '&':  out += "&amp;";  break;
            case '<':  out += "&lt;";   break;
            case '>':  out += "&gt;";   break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&#39;";  break;
            default:   out += c;
        }
    }
    return out;
}

CROW_ROUTE(app, "/greet")([](const crow::request& req) {
    const char* name = req.url_params.get("name");
+++     std::string html = "<h1>Hello, " + html_escape(name ? name : "") + "!</h1>";
    return crow::response(html);
});
// Crow's mustache templates escape {{name}} automatically (but not {{{name}}}).
```

## Why
The query parameter is pasted into HTML. `?name=<script>...</script>` runs in the browser of anyone who opens the link.

## Fix
Escape the five HTML metacharacters before inserting text into HTML, or use a template engine that escapes by default.
