# CWE-346
applicability: native
context: settings API of a network camera (cpp-httplib)

## Vulnerable
```cpp
void start_admin(httplib::Server& srv) {
    srv.set_pre_routing_handler([](const httplib::Request& req, httplib::Response& res) {
        // No login needed: only people in the home network can get here
>>>         if (!is_private_address(req.remote_addr)) {
            res.status = 403;
            return httplib::Server::HandlerResponse::Handled;
        }
        return httplib::Server::HandlerResponse::Unhandled;
    });

    srv.Get("/wifi", [](const httplib::Request&, httplib::Response& res) {
        res.set_content(wifi_settings_json(), "application/json");
    });
}
```

## Secure
```cpp
void start_admin(httplib::Server& srv, std::set<std::string> hosts, std::string token) {
+++     // hosts: this device's own names, such as "192.168.1.20" and "camera.local"
+++     srv.set_pre_routing_handler([=](const httplib::Request& req, httplib::Response& res) {
+++         bool known_host = hosts.count(req.get_header_value("Host")) == 1;
+++         bool logged_in = same_secret(req.get_header_value("X-Admin-Token"), token);
+++         if (!is_private_address(req.remote_addr) || !known_host || !logged_in) {
            res.status = 403;
            return httplib::Server::HandlerResponse::Handled;
        }
        return httplib::Server::HandlerResponse::Unhandled;
    });

    srv.Get("/wifi", [](const httplib::Request&, httplib::Response& res) {
        res.set_content(wifi_settings_json(), "application/json");
    });
}
```

## Why
The camera checks where the connection comes from, and after DNS rebinding it comes from a perfectly good place: the laptop of somebody in the living room. The browser on that laptop has opened `http://evil.example`, whose name now points to `192.168.1.20`. The camera sees a private address and hands over the Wi-Fi password, and the page can read it. Localhost isn't the only target: every device in the network that trusts its neighbours has this problem.

## Fix
The camera now accepts only requests that were addressed to *it*: `Host` must be one of its own names, without a port because it uses port 80. It also asks for a secret that the owner receives when setting it up and that the camera's app sends in a header, compared in constant time by `same_secret`. Either check would stop the rebound page, which can't change `Host` and doesn't know the token. The token also stops other devices in the network, which can send any `Host` they like. Over plain HTTP, though, somebody in the network might read the token on its way, so a real product should use HTTPS as well.
