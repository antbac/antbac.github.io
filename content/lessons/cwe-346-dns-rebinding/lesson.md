<!--
  Sources:
  https://cwe.mitre.org/data/definitions/346.html (Origin Validation Error; the CWE that NVD lists for the Ollama case below. Other databases file DNS rebinding under CWE-350, CWE-290 or CWE-1188)
  Web pages marked (search) could not be opened from the build environment; those facts were confirmed through search results. Source files were read directly.
  Sources for the incidents in Impact:
  https://www.nccgroup.com/research/technical-advisory-ollama-dns-rebinding-attack-cve-2024-28224/ (search; NCC Group, 8 April 2024: full access to the Ollama API from a web page, rebinding in as little as 3 seconds, proof of concept that steals data)
  https://nvd.nist.gov/vuln/detail/CVE-2024-28224 (search; Ollama before 0.1.29)
  https://github.com/ollama/ollama/blob/v0.1.29/server/routes.go (allowedHostsMiddleware: 403 for an unknown Host when listening on loopback; not present in v0.1.28)
  https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-w48q-cv73-mx4w and https://nvd.nist.gov/vuln/detail/CVE-2025-66414 (search; MCP TypeScript SDK, protection off by default before 1.24.0; stdio not affected)
  https://nvd.nist.gov/vuln/detail/CVE-2025-66416 (search; MCP Python SDK before 1.23.0)
  https://nvd.nist.gov/vuln/detail/CVE-2026-34742 (search; MCP Go SDK before 1.4.0) and https://github.com/modelcontextprotocol/go-sdk/blob/v1.4.0/mcp/streamable.go (Host check for requests that arrive on a loopback address)
  https://nvd.nist.gov/vuln/detail/CVE-2026-35568 (search; MCP Java SDK before 1.0.0)
  Techniques:
  https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-11-25/basic/transports.mdx (servers must validate Origin, should bind to localhost and should authenticate)
  https://github.com/nccgroup/singularity (search; a DNS rebinding test tool)
  https://github.com/WICG/local-network-access/blob/main/index.bs (sections "DNS rebinding" and "Scope of Mitigation": the browser checks the IP address of each new connection; it mitigates, and local services must still defend themselves)
  https://developer.chrome.com/blog/local-network-access (search; permission prompt from Chrome 142)
  https://swmansion.com/insights/a-website-can-read-your-local-mcp-server-and-here-s-how-to-stop-it/ (search; the attack still worked in Safari when retested in September 2026)
  https://fetch.spec.whatwg.org/#origin-header (no Origin header on same-origin GET and HEAD requests)
  https://www.w3.org/TR/fetch-metadata/ (Sec-Fetch-* is sent only to potentially trustworthy URLs)
  Checked by running (Jan 2027): all seven examples, vulnerable and secure (stubbed handlers for Go, Java and C++), attacked from a page in Chromium that was loaded under an attacker's name and then connected to 127.0.0.1. With Local Network Access switched off, every vulnerable version answers and every secure one refuses; with it on (the default), Chromium blocks the request. The same runs showed no Origin on a same-origin GET, an Origin on a POST, and no Sec-Fetch-Site over HTTP.
-->
# CWE-346
order: 57
name: Origin Validation Error
short: DNS Rebinding
category: Web & Requests

## Summary
A guard at an office lets Mallory phone one person: "my colleague Tom". The guard looks up Tom's extension in a phone book, and the call goes through. But Mallory prints that phone book. While the call is going on, she changes Tom's entry to the number of the safe room. The next time the guard connects her to "Tom", the safe room answers. The guard did nothing wrong: the *name* was the same all along.

The guard is your browser. Its most important rule, the **same-origin policy**, says that a page may only read answers from its own **origin**: the same scheme, the same host *name* and the same port. The phone book is DNS, which turns a name into an IP address, and whoever owns a domain decides what its entry says. The safe room is a program on your own computer, such as a development server, a local AI model or a helper app. Many of them have no password, because "only this computer can reach them".

Walk-through: Alice runs a notes tool on `127.0.0.1:8000`, without a login. She opens a link to `http://evil.example:8000`. Mallory's DNS server gives Mallory's real address, with the remark "valid for one second", and Alice's browser loads the page. Its script waits a moment and then requests `/notes` from its own site. The browser asks DNS again. This time the answer is `127.0.0.1`. So the browser connects to Alice's notes tool, still believing that it's talking to `evil.example`. The page may read the answer, because name and port haven't changed. It sends Alice's notes to Mallory. This trick is called **DNS rebinding**.

The usual protections look in the wrong direction. Listening on `127.0.0.1` doesn't help, because the request really comes from Alice's computer. CORS and CSRF checks look for requests from *another* site, but for the browser this is the *same* site.

One thing gives the attack away. The browser writes the name it believes in into every request: `Host: evil.example:8000`. A script on the page can't change that header. Nobody calls the notes tool `evil.example`, so the tool must check the `Host` header against the few names it really has, and refuse everything else.

## Impact
A web page that you merely visit can use the programs on your computer, or the printer, router and camera in your network, as if it were you. Unlike ordinary cross-site request forgery, it can also *read* the answers. What that means depends on the program: notes and files are stolen, settings are changed, and a tool that can run commands runs the attacker's.

A real case: **Ollama** runs AI models on your own computer and offers an API on localhost without a login. In April 2024, NCC Group showed that any website could get full access to that API through DNS rebinding (CVE-2024-28224), in as little as three seconds, and built a demonstration that stole data. Version 0.1.29 fixed it with a short function that looks at the `Host` header and answers `403` if the name isn't a local one.

The same mistake came back with the **Model Context Protocol (MCP)**, which connects AI assistants to tools, often through small servers on the developer's computer. The official SDKs didn't switch on a protection by default, so a local HTTP server without a login was open to every website its user visited. This was fixed in the TypeScript SDK in 1.24.0 (CVE-2025-66414), in Python in 1.23.0 (CVE-2025-66416), in Go in 1.4.0 (CVE-2026-34742) and in Java in 1.0.0 (CVE-2026-35568): four languages, one missing check.

## Prevention
- Check the `Host` header of every request against a short list of exact names, such as `localhost`, `127.0.0.1` and `[::1]`, before any other code runs. Refuse the rest.
- Use what your framework has: `TrustedHostMiddleware` in Starlette and FastAPI, `ALLOWED_HOSTS` in Django, `AllowedHosts` in ASP.NET Core. Never set it to `*` to get rid of an error message. Add the missing name instead.
- Compare whole names. `startsWith("localhost")` also accepts `localhost.evil.example`, a name that anybody can create in their own domain.
- Ask for a secret as well. Create a random token at startup and require it in each request, as Jupyter does. That also stops other programs and users on the same computer, who can send any `Host` they like.
- Don't count on cookies being absent. After rebinding, the browser sends no cookies for `localhost`, which protects tools with a real login, but a tool without a login has nothing to protect it.
- Keep listening on `127.0.0.1` and not on `0.0.0.0`. It keeps other computers out, but it doesn't keep out the browser on this one.
- Avoid HTTP if only local programs need to talk to each other. A web page can't open a Unix domain socket, a named pipe or another program's standard input.
- Use HTTPS with a real certificate for devices and internal sites. After rebinding, the certificate doesn't fit the attacker's name, so the browser refuses the connection.
- Keep the `Origin` check too. It stops ordinary cross-site requests, which carry the correct `Host`. Compare `Origin` with a fixed list, never with the request's own `Host` header.
- Treat browser protection as a bonus. Since version 142, Chrome blocks a plain HTTP page that tries this, and asks the user before an HTTPS page may contact the local network. But not every browser does, people use old versions, and users can click "Allow".
- Test it: `curl -H "Host: evil.example" http://127.0.0.1:8000/` must be refused.

## Quiz
Q: A local tool has no login and listens only on `127.0.0.1`. Why can a website still reach it?
- [ ] `127.0.0.1` can be reached from the internet if the firewall is off
- [ ] The website installs a program on the computer first
- [x] The request is sent by the user's own browser, which runs on that computer
- [ ] It can't: this is exactly what `127.0.0.1` prevents
> Listening on `127.0.0.1` keeps out other *computers*. The browser is a program on the same computer, and it runs scripts from every site the user opens. Nothing has to be installed, and no firewall is involved, because the connection never leaves the machine.

Q: The page at `http://evil.example:8000` has been rebound to `127.0.0.1`. Why does the browser let its script read the answer from the local tool?
- [ ] Because the local tool sends `Access-Control-Allow-Origin: *`
- [x] Because scheme, host name and port are the same as the page's own, and the IP address isn't part of the origin
- [ ] Because browsers turn off the same-origin policy for local addresses
- [ ] Because the page is loaded over HTTP, where the same-origin policy doesn't apply
> An origin consists of scheme, host name and port. The address behind the name may change, and for honest sites it often does, for example when a server moves. So no CORS header is needed: to the browser this isn't a cross-origin request at all. The policy applies to HTTP pages and to local addresses as well.

Q: A tool refuses each request whose `Origin` header names another site, and lets requests without an `Origin` through. What happens to a rebound page that sends a `GET`?
- [x] It gets through, because browsers send no `Origin` with a same-origin `GET`
- [ ] It is refused, because `Origin` contains `http://evil.example:8000`
- [ ] It is refused, because the browser sends `Origin: null`
- [ ] It gets through only if the user is logged in
> For a `GET` to its own origin, the browser leaves the `Origin` header out. A `POST` would carry `http://evil.example:8000` and be refused, so the check is useful, but it has a hole exactly where data is read. `Host` is present in every request and shows the attacker's name.

Q: Anybody can send any `Host` header with `curl`. Why does checking it still stop DNS rebinding?
- [ ] `curl` can't connect to `127.0.0.1`
- [ ] The `Host` header is encrypted by the browser
- [ ] It doesn't: a check of a header is never of any use
- [x] The attacker isn't using `curl` but a script in the victim's browser, and there the browser writes `Host`
> Ask who writes the header. Here it's the victim's browser, which is honest and doesn't let scripts change `Host`. Somebody with `curl` on the same computer *can* lie, and that's why `Host` is no replacement for a login. The check answers "which name did the browser use?", not "who are you?".

Q: After an update, a local server answers a colleague's requests to `http://devbox:8000` with "Invalid Host header". What is the right fix?
- [ ] Allow all hosts with `*`, because the server is only used internally
- [ ] Accept every name that contains `devbox`
- [x] Add exactly `devbox` to the list of allowed hosts
- [ ] Compare `Host` with `Origin` and accept the request if they match
> The server is doing its job: it was called by a name it doesn't know. Tell it that name. `*` switches the protection off, and internal servers are the very target of this attack. "Contains" also accepts `devbox.evil.example`. And on a rebound page `Host` and `Origin` match perfectly, because both hold the attacker's name.
