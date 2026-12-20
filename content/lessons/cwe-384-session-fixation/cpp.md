# CWE-384
applicability: native
context: Drogon (sessions enabled)

## Vulnerable
```cpp
app().registerHandler("/login",
    [](const HttpRequestPtr& req, std::function<void(const HttpResponsePtr&)>&& callback) {
        auto userId = verifyPassword(req->getParameter("email"), req->getParameter("password"));
        if (!userId) {
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k401Unauthorized);
            return callback(resp);
        }
>>>         req->session()->insert("userId", *userId);
        callback(HttpResponse::newRedirectionResponse("/dashboard"));
    },
    {Post});
```

## Secure
```cpp
app().registerHandler("/login",
    [](const HttpRequestPtr& req, std::function<void(const HttpResponsePtr&)>&& callback) {
        auto userId = verifyPassword(req->getParameter("email"), req->getParameter("password"));
        if (!userId) {
            auto resp = HttpResponse::newHttpResponse();
            resp->setStatusCode(k401Unauthorized);
            return callback(resp);
        }
+++         req->session()->changeSessionIdToClient();   // new ID sent with this response
        req->session()->insert("userId", *userId);
        callback(HttpResponse::newRedirectionResponse("/dashboard"));
    },
    {Post});
```

## Why
`req->session()` is the session identified by the `JSESSIONID` cookie the browser sent, so the user ID is attached to the pre-login session ID. An attacker who planted that cookie keeps using it and is treated as the logged-in user.

## Fix
`Session::changeSessionIdToClient()` makes Drogon generate a new session ID when it sends this response and invalidate the old one, so the ID the attacker knows no longer reaches the logged-in session. The session data, including `userId`, moves to the new ID.
