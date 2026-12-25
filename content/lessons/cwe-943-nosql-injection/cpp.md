# CWE-943
applicability: native
context: Crow + nlohmann::json + mongocxx

## Vulnerable
```cpp
CROW_ROUTE(app, "/reset-password").methods(crow::HTTPMethod::POST)
([&](const crow::request& req) {
    auto body = nlohmann::json::parse(req.body, nullptr, false);
    if (body.is_discarded()) return crow::response(400);
>>>     nlohmann::json filter = {{"resetToken", body["token"]}};
    auto user = users.find_one(bsoncxx::from_json(filter.dump()));
    if (!user) return crow::response(400, "invalid or expired token");
    set_password(user->view()["_id"].get_oid().value, body.value("newPassword", ""));
    return crow::response(204);
});
```

## Secure
```cpp
using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_document;

CROW_ROUTE(app, "/reset-password").methods(crow::HTTPMethod::POST)
([&](const crow::request& req) {
    auto body = nlohmann::json::parse(req.body, nullptr, false);
    if (body.is_discarded()) return crow::response(400);
+++     auto token = body.find("token");
+++     auto password = body.find("newPassword");
+++     if (token == body.end() || !token->is_string() || token->get<std::string>().empty() ||
+++         password == body.end() || !password->is_string()) return crow::response(400);
+++     auto user = users.find_one(make_document(kvp("resetToken", token->get<std::string>())));
    if (!user) return crow::response(400, "invalid or expired token");
    set_password(user->view()["_id"].get_oid().value, password->get<std::string>());
    return crow::response(204);
});
```

## Why
`body["token"]` is copied into the filter as whatever JSON value it is, so `{"$ne": null}` survives the round trip through `dump()` and `from_json` as an operator, and the query matches any user with a pending reset.

## Fix
The token must be present and a non-empty string before anything is built, and the filter is made with the BSON builder from a `std::string`, so it can only ever be a value. Converting JSON text to BSON is fine for constants, never for data the client shaped.
