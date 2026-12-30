# CWE-524
applicability: native
context: caching reverse proxy (cache, forward_to_origin and parse_cache_control are the proxy's own helpers)

## Vulnerable
```cpp
Response handle_get(const Request& req) {
    const std::string key = req.host + req.target;   // path and query
>>>     const bool cacheable = has_static_extension(req.path);  // .css, .js, .png
    if (cacheable) {
        if (auto hit = cache.get(key)) return *hit;
    }
    Response res = forward_to_origin(req);
    if (cacheable && res.status == 200) {
        cache.put(key, res, std::chrono::minutes(5));
    }
    return res;
}
```

## Secure
```cpp
Response handle_get(const Request& req) {
    const std::string key = req.host + req.target;   // path and query
    if (auto hit = cache.get(key)) return *hit;

    Response res = forward_to_origin(req);
+++     const CacheControl cc = parse_cache_control(res.header("Cache-Control"));
+++     const bool shareable = cc.is_public && !cc.is_private && !cc.no_store && !cc.no_cache
+++                         && res.header("Set-Cookie").empty()
+++                         && res.header("Vary").empty();
+++     if (shareable && res.status == 200 && cc.max_age.count() > 0) {
+++         cache.put(key, res, cc.max_age);
    }
    return res;
}
```

## Why
The proxy guesses from the *request* whether the answer is the same for everyone. But the origin decides what a URL returns, and many applications answer `/account/x.css` with the account page. The proxy then stores that page, cookies included, and serves it to anyone who asks for the same address. It never looks at the `Cache-Control` header that would have told it not to.

## Fix
The decision now depends on the *response*: only what the origin marks `public`, with a lifetime, is stored. Anything without a header is treated as private. Responses that set a cookie are never shared, and those with a `Vary` header (they depend on request headers that aren't in the key) are skipped to keep this small proxy simple.
