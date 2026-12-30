<!--
  Sources for the incident in Impact (Capital One, 2019):
  https://www.capitalone.com/about/newsroom/capital-one-announces-data-security-incident/ (about 100 million people in the US and 6 million in Canada; about 140,000 SSNs and 80,000 bank account numbers; reported via responsible disclosure on 17 July 2019)
  https://www.darkreading.com/cloud-security/capital-one-breach-affects-100m-us-citizens-6m-canadians (scale)
  https://www.huntress.com/threat-library/data-breach/capital-one-data-breach (misconfigured WAF, SSRF to the metadata service, temporary credentials used to copy data from storage)
  https://fortune.com/2020/08/07/capital-one-fined-80-million-data-breach/ ($80 million OCC penalty)
  https://www.justice.gov/usao-wdwa/pr/former-seattle-tech-worker-convicted-wire-fraud-and-computer-intrusions (June 2022 conviction)
  https://www.cnbc.com/2022/06/18/former-amazon-employee-convicted-in-capital-one-hack.html (former AWS engineer; seven federal counts)
  https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/ (IMDSv2: PUT-started session token, refuses requests with X-Forwarded-For)
  CWE entry:
  https://cwe.mitre.org/data/definitions/918.html
-->
# CWE-918
order: 22
name: Server-Side Request Forgery (SSRF)
short: Server-Side Request Forgery (SSRF)
category: Web & Requests
playground: ssrf

## Summary
Lots of features fetch a URL the user typed in: link previews, "import from URL", webhooks, "set profile picture from the web". Each one hands the user a remote control for your server's network connection. That matters because your server stands *inside* the building. From the internet, nobody can reach `http://localhost:8080/admin`, the Redis box at `10.0.0.5:6379`, or the cloud's metadata service. Your server can reach all of them, and it doesn't ask why.

A walk-through: a chat app shows a preview card for every link. Mallory pastes this as her "link":

`http://169.254.169.254/latest/meta-data/iam/security-credentials/`

That address is the cloud instance metadata service: a little help desk that only answers machines inside the cloud and hands them their own configuration, including temporary cloud credentials. The preview code dutifully fetches it, and the reply contains the name of the server's role. Mallory pastes the URL again with the role name on the end, and the "preview" now shows an access key, a secret key and a session token. With those she can call the cloud API as your server, which often means reading every storage bucket it can reach. She never broke in. She asked the receptionist to fetch something from the back office, and the receptionist did.

The tricky part is that "block internal addresses" is much harder than it sounds. The same machine answers to `127.0.0.1`, `127.1`, `2130706433`, `[::1]` and `localtest.me`. A public URL can redirect to an internal one. A hostname can resolve to a public IP when you check it and to `127.0.0.1` a second later when you fetch it.

## Impact
Reading internal admin panels and databases that were "safe because they're not on the internet", stealing cloud credentials from the metadata service, scanning the internal network from the inside, and sometimes running code by talking to internal services that never expected visitors (Redis, Elasticsearch, unauthenticated admin APIs).

A real incident: in July 2019, **Capital One** disclosed that an attacker had copied data on about 100 million people in the US and about 6 million in Canada, including about 140,000 Social Security numbers and 80,000 bank account numbers. Public analyses describe a textbook SSRF chain: a misconfigured web application firewall in Capital One's AWS environment could be made to send requests on the attacker's behalf, the attacker pointed it at the metadata service, and the temporary credentials it returned were used to copy data out of storage. The bank learned about it from an outside tip through its responsible disclosure program. Regulators fined Capital One $80 million in 2020, and a former AWS engineer was convicted in 2022. AWS's answer was IMDSv2: the metadata service now requires a session token that can only be obtained with a `PUT` request, and it refuses requests that carry an `X-Forwarded-For` header, so a simple forwarded `GET` comes back empty-handed.

## Prevention
- If the feature only needs a few destinations (a payment provider, your own CDN), allow-list exactly those hosts. That beats any blocklist.
- For "fetch any URL" features, allow only `http` and `https`, resolve the hostname, and reject loopback, private, link-local (`169.254.0.0/16`) and other non-public addresses, for IPv4 and IPv6.
- Then connect to the exact IP you checked, not the hostname again. Otherwise DNS rebinding lets the name resolve to a public IP for the check and to `127.0.0.1` for the fetch.
- Turn off automatic redirects, or validate every hop the same way: a harmless public URL can answer with a redirect to `http://169.254.169.254/`.
- Defense in depth: run the fetcher in a network segment that can't reach anything sensitive (or send it through an egress proxy that enforces the rules), require IMDSv2 on AWS, and give the server's cloud role only the permissions it really needs.
- Don't send the raw response back to the user. A preview needs a title and an image, not the full body of whatever the server fetched.

## Quiz
Q: A URL-preview feature rejects any URL whose host is `localhost` or `127.0.0.1`. Why isn't that enough?
- [ ] It is enough: no other address on the server's network is sensitive
- [x] The same target is reachable as `127.1`, `[::1]`, `2130706433`, a DNS name that resolves to it, or a redirect
- [ ] It is enough, as long as the comparison is case-insensitive
- [ ] It only matters if the server runs in the cloud
> A list of forbidden strings loses to the many spellings of one address: all of `127.0.0.0/8`, IPv6 loopback, decimal IPs, DNS names that resolve to internal IPs, and redirects. Case doesn't help when the attacker changes the spelling entirely. And the internal network (databases, admin panels, `10.x` hosts) is a target in any data centre, not just the cloud. Check the *resolved* IP against blocked ranges, or better, use an allow-list.

Q: An attacker gets your link-preview feature to fetch `http://169.254.169.254/latest/meta-data/iam/security-credentials/my-role`. Why is that so serious?
- [ ] It isn't: that address is private, so the response can't leave your network
- [ ] It reveals the server's public IP address, which helps target a DDoS attack
- [x] It returns temporary cloud credentials the attacker can use to call the cloud API as your server
- [ ] It makes the server download malware from the attacker's site
> The metadata service only accepts requests from inside the instance, but your server *is* inside, and the preview hands the reply straight to the attacker. That's how a private address leaks. Your public IP is already public. The danger isn't anything the server downloads: the credentials it hands out often unlock storage buckets or more, which is what happened at Capital One. Requiring IMDSv2 and giving the role minimal permissions limits the damage.

Q: The server resolves the hostname, checks that the IP is public, then calls `fetch(url)`. How can an attacker still reach an internal service?
- [ ] By adding an unusual port number to the URL
- [ ] By using `https` instead of `http`, so the check can't see the traffic
- [ ] They can't: once the IP is checked, the request is safe
- [x] DNS rebinding: their domain returns a public IP for the check and `127.0.0.1` when `fetch` looks it up again
> The check and the connection do two separate DNS lookups, and the attacker controls the DNS answers, so with a very short TTL the answer can change in between. Ports and schemes don't change which IP gets contacted, and the check never inspects traffic anyway. The fix is to connect to the IP you validated (for example in the HTTP client's connect hook or a custom resolver), or to route all fetches through an egress proxy that enforces the policy.

Q: Your preview fetcher validates the URL, connects to the checked IP and returns only the page title. A team-mate adds `follow_redirects=True` "because many sites redirect to HTTPS". What's the risk?
- [x] A public page the attacker controls can answer `302 Location: http://169.254.169.254/...`, and the client follows it without any checks
- [ ] None: redirects are always to the same host
- [ ] Only a performance cost from the extra round trip
- [ ] Redirects reveal the user's cookies to the target site
> Your validation ran on the first URL only. The HTTP client follows the redirect by itself, to whatever address the attacker's server names, internal ones included. Redirects can point anywhere, not just to the same host. And the server-side fetcher isn't carrying the user's browser cookies at all. Handle redirects yourself: read the `Location`, run the full check on it, cap the number of hops, then fetch.
