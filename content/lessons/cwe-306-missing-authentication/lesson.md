<!--
  Sources for the incident in Impact (Tesla Kubernetes console, 2018):
  https://fortune.com/2018/02/20/tesla-hack-amazon-cloud-cryptocurrency-mining/
  https://www.engadget.com/2018-02-20-tesla-cryptojacking-report.html (console not password-protected, AWS credentials, cryptocurrency mining)
  https://www.techtarget.com/searchsecurity/news/252435506/Cryptojacking-attacks-hit-enterprises-cloud-servers (S3 bucket with vehicle telemetry; hundreds of open Kubernetes consoles)
  https://www.scworld.com/news/teslas-aws-servers-hijacked-by-cryptominers (CloudFlare-hidden mining pool, low CPU use)
  CWE entry:
  https://cwe.mitre.org/data/definitions/306.html
-->
# CWE-306
order: 21
name: Missing Authentication for Critical Function
short: Missing Authentication
category: Access Control

## Summary
Some functions are too dangerous to hand to strangers: resetting the configuration, exporting the customer database, rebooting a device, creating an admin account. Missing authentication means one of them answers anybody, without asking *who are you?* first. Not a weak password, not a bypass: no question at all. It's a bank vault with a sturdy door, a time lock and a sign reading *Staff only*, and the door propped open with a chair.

A walk-through: an ops team adds `POST /internal/reset-config` so they can fix a broken deployment quickly. Logging in is a hassle in an emergency, and "nobody outside knows the URL," so the route has no login check. Months later a scanner that tries common words (`/internal`, `/admin`, `/debug`) finds it, or someone spots the path in a JavaScript bundle or a leaked log. The attacker sends one request with no cookie and no token: `curl -X POST https://shop.example.com/internal/reset-config`. The server replies `ok` and quietly puts every setting back to its defaults. The attacker didn't break the lock. There was no lock.

It usually happens in one of three ways: a route added outside the usual login middleware, a security config that says "protect these paths" (so every new path starts out unprotected), or a management port or admin console that "only runs on the internal network" until a firewall rule, a cloud default or a port forward puts it on the internet. A secret URL isn't authentication, and neither is "it's on our network": both are guesses about who can reach the door, not checks on who walks through it.

## Impact
Whatever the function does, anyone can now do it: read or wipe data, change settings, create accounts, run commands, take over devices. Because no credentials are needed, attacks can be fully automated, and the same scan hits thousands of exposed admin panels, routers, cameras and dashboards across the internet in an afternoon.

A real incident: in February 2018 the cloud security firm RedLock reported that Tesla's Kubernetes administration console was on the internet with no password. Intruders had found it first. Inside, they picked up Tesla's Amazon Web Services credentials, which reached an S3 storage bucket holding sensitive data including vehicle telemetry, and they used Tesla's cloud computers to mine cryptocurrency. They even kept their CPU use low and hid the mining server behind CloudFlare so nobody would notice. RedLock said it had found hundreds of other Kubernetes consoles open the same way. One missing login turned a world-famous carmaker into somebody else's crypto farm.

## Prevention
- Deny by default: install authentication globally (middleware, a Spring Security `anyRequest().authenticated()`, an ASP.NET Core `FallbackPolicy`) and keep a short, explicit list of public routes, so a new endpoint is protected before anyone remembers to protect it.
- Treat "internal", "hidden" and "nobody knows the URL" as no protection at all. Paths leak through JavaScript bundles, logs, browser history, documentation and scanners.
- Network location is a second layer, not the first: admin consoles and management ports still need a login (or mutual TLS, or a signed service token) even behind a firewall or VPN.
- Ask for fresh proof of identity (password again, or a second factor) before the most dangerous actions, such as changing the admin email or deleting all data.
- Compare secrets and tokens in constant time (`hmac.compare_digest`, `crypto.timingSafeEqual`, `MessageDigest.isEqual`) so the check doesn't leak them byte by byte.
- Test with no credentials at all: an automated test that calls every route without a session and expects 401 catches the forgotten one.

## Quiz
Q: An undocumented `POST /internal/reset-config` endpoint has no login check. The team says "nobody outside knows the URL." Is that enough?
- [ ] Yes, as long as the path isn't linked from any page or listed in `robots.txt`
- [ ] Yes, if the path also contains a random segment such as `/internal/8f3k2/reset-config`
- [x] No: URLs leak through JavaScript bundles, logs, browser history and scanners, and the server would obey whoever finds it
- [ ] No, but switching it from `POST` to `GET` would make it safe enough
> Secrecy of a URL is not authentication: once it leaks (and it will), nothing stands between the attacker and the function. Keeping it out of links and `robots.txt` only means you don't advertise it: scanners guess common paths like `/internal` anyway. A random path segment is a password sent in every URL, which ends up in logs and history. Switching to `GET` makes things worse: now a link or an image tag can trigger the reset.

Q: What's the best way to make sure a new endpoint never ships without authentication?
- [x] Require authentication globally and list the few public routes explicitly, so a forgotten check fails closed
- [ ] Add a "did you add `@login_required`?" item to the code-review checklist
- [ ] Protect a list of sensitive paths in the security config, such as `/admin/**` and `/api/**`
- [ ] Run the admin endpoints on a different port than the public site
> With deny by default, forgetting means the route returns 401 until someone deliberately marks it public. A checklist relies on the same memory that forgot the decorator. A list of protected paths is the opposite default: anything added outside it, like `/internal/reset-config`, is open. A separate port is only as safe as the firewall in front of it, and it still answers anyone who can reach it.

Q: A management console runs on the company's internal network behind a firewall, with no login. Which statement is right?
- [ ] It's safe, because firewalls block all traffic from the internet
- [ ] It's safe as long as the console is only reachable over the VPN
- [ ] It needs a login only if it handles personal data
- [x] It still needs authentication: a misconfigured firewall, a compromised laptop on the network or an SSRF bug elsewhere all let attackers reach it
> The network is a useful second fence, not a substitute for asking who's there. Firewall rules and cloud defaults change, VPN accounts get phished, and once attackers are inside one machine they can talk to everything else on the network. An SSRF bug lets them make your own server send the request. A console that can reset systems needs a login whether or not it touches personal data.
