# CWE-918
order: 22
name: Server-Side Request Forgery (SSRF)
short: Server-Side Request Forgery (SSRF)
category: Web & Requests
playground: ssrf

## Summary
The server fetches a URL the user supplied, for example for a link preview, a webhook or "import from URL". That makes the server a proxy that runs *inside* your network. The attacker can't reach `http://localhost:8080/admin` or `http://10.0.0.5:6379/` from the internet, but your server can, and it will happily fetch them if asked nicely. Example: the attacker submits `http://169.254.169.254/latest/meta-data/iam/security-credentials/` as their "profile picture URL", and the server fetches the cloud provider's metadata service and hands back temporary cloud credentials.

## Impact
Reading internal admin panels and databases, stealing cloud credentials from the metadata service, and scanning the internal network from the inside. Public analyses of the 2019 Capital One breach describe this pattern: a misconfigured web application firewall on AWS was tricked into requesting the metadata service, and the credentials it returned were used to download data on more than 100 million people. AWS later introduced IMDSv2, which requires a session token that a simple forwarded GET request can't obtain.

## Prevention
- Allow-list the hosts and schemes the feature actually needs; for "fetch any URL" features, allow only `http` and `https`.
- Resolve the hostname and reject private, loopback, link-local and metadata addresses, then connect to the exact IP you checked — otherwise DNS rebinding lets a name resolve to a public IP for the check and to `127.0.0.1` for the fetch.
- Disable redirects or re-validate every hop: a public URL can answer with a redirect to `http://169.254.169.254/`.
- Segment the network so the fetching service can't reach anything sensitive, and require IMDSv2 on AWS.

## Quiz
Q: A URL-preview feature rejects any URL whose host is `localhost` or `127.0.0.1`. Why isn't that enough?
- [ ] It is enough: other addresses aren't reachable from the server
- [ ] It is enough, as long as the check is case-insensitive
- [ ] Attackers can only get around it if the server runs in the cloud
- [x] The same target can be reached as `127.0.0.2`, `[::1]`, `2130706433`, an attacker's DNS name, or via a redirect
> A blocklist of strings loses to the many spellings of the same address: all of `127.0.0.0/8`, IPv6 loopback, decimal IPs, DNS names that resolve to internal IPs, and redirects. Internal networks exist outside the cloud too. Check the *resolved* IP against blocked ranges, or better, use an allow-list.

Q: What's the classic high-value SSRF target in cloud environments?
- [ ] The application's own public homepage
- [x] The instance metadata service at `169.254.169.254`, which can return credentials
- [ ] The cloud provider's public status page
> Fetching your own public pages gains the attacker nothing they couldn't get directly. The metadata service is only reachable from inside the instance and can hand out the instance's credentials, which may give access to storage buckets or the whole cloud account.

Q: The server resolves the hostname, checks the IP is public, then calls `fetch(url)`. How can an attacker still reach an internal service?
- [x] DNS rebinding: their domain returns a public IP for the check and `127.0.0.1` when `fetch` resolves it again
- [ ] By adding a port number to the URL
- [ ] By using `https` instead of `http`
> Checking and connecting are two separate DNS lookups, and the attacker controls the DNS answers, so they can change in between (with a very short TTL). Ports and schemes don't change which IP is contacted. The fix is to connect to the IP you validated, for example in the HTTP client's connect hook, or to route through an egress proxy that enforces the policy.
