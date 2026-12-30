<!--
  Sources for the incident in Impact (Patreon, 2015):
  https://techcrunch.com/2015/10/05/patreon-hacked-gigabytes-of-data-and-code-leaked (debug version, data and source code dumped)
  https://www.scworld.com/news/patreons-hack-exposes-data-on-2-3-million-users (2.3 million users; Detectify warned about the exposed Werkzeug debugger days before)
  https://securityaffairs.com/40665/cyber-crime/patreon-crowdfunding-hacked.html (Werkzeug debugger, remote code execution)
  https://news.sophos.com/en-us/2015/10/02/patreon-hacked-all-it-takes-is-one-mistake/ (Jack Conte: publicly accessible debug version; non-production servers moved behind a firewall)
  https://haveibeenpwned.com/breach/Patreon (added 2 Oct 2015; full database copy, bcrypt passwords)
  CWE entry:
  https://cwe.mitre.org/data/definitions/284.html
-->
# CWE-284
order: 19
name: Improper Access Control
short: Improper Access Control
category: Access Control

## Summary
Access control answers one question: *who may touch this?* CWE-284 is the umbrella for every way that answer comes out wrong. Its siblings in this category are specific (no check at all, the wrong check, a guessable ID). This lesson covers the classic family resemblance: the lock exists, but the attacker is holding the key, because the decision rests on something they control or on a door nobody remembered was there.

A walk-through: the metrics page is "internal only", and the code enforces that by letting in requests whose `X-Forwarded-For` header says `127.0.0.1`. The idea is that only the server itself would ever claim to be localhost. But a header is just a line of text the client writes, like a name tag at a conference. Mallory runs `curl -H "X-Forwarded-For: 127.0.0.1" https://app.example/admin/metrics`, the server reads her name tag, concludes she's the server, and opens up. The same trick works with `Host: localhost`, a `Referer` from the admin page, a hidden `is_admin=true` form field, or a cookie that says `role=admin`.

The other half of the family is the forgotten door: a debug console, a framework's management endpoints, a staging copy of the site, or a private key file with world-readable permissions. Nobody decided these should be public. Nobody decided they shouldn't be, either.

## Impact
Anything behind the lock: reading or changing data, admin functions and, when the forgotten door is a debug console, running code on the server. These bugs need no exploit skill. The attacker sends one request with a header you trusted, or finds a URL you thought nobody knew.

A real incident: in 2015 the crowdfunding site **Patreon** had a debug version of its site reachable from the internet. It was a Python app with the Werkzeug debugger switched on, and that debugger includes an interactive console that runs whatever Python you type into it. Security researchers at Detectify said it had been visible on Shodan, a search engine for internet-connected devices, and they had warned Patreon about it days before the breach became public. Attackers got in, and in early October the data appeared online: a copy of the database with about 2.3 million email addresses, private messages and bcrypt password hashes, along with Patreon's source code. Founder Jack Conte said the cause was a publicly accessible debug version, and Patreon moved its non-production servers behind a firewall. The production site's access control was irrelevant: the attackers walked in through the copy nobody was guarding.

## Prevention
- Decide access from things the attacker can't forge: an authenticated session and a role or policy checked on the server. Never from `X-Forwarded-For`, `Host`, `Referer`, hidden fields, or a client-side cookie that just *says* what role you have.
- If you run behind a proxy, configure the exact number of trusted hops (Express `trust proxy`, Werkzeug `ProxyFix`, ASP.NET forwarded-headers options) so client-supplied values are discarded. An IP restriction is an extra layer, not the lock.
- Inventory every entry point, including debug consoles, management endpoints such as Spring Boot Actuator, health checks, admin tools and staging copies. Disable what production doesn't need and put the rest behind authentication.
- Deny by default: a new route, endpoint or file is closed until someone writes down who may use it.
- Apply least privilege to files, processes and service accounts: secrets readable only by the service that uses them (`0600`), and services running with only the rights they need.

## Quiz
Q: An admin API only answers requests whose `X-Forwarded-For` header is `127.0.0.1`. The app sits directly on the internet, with no proxy in front. Is that safe?
- [ ] Yes, because only the server itself can send requests from `127.0.0.1`
- [x] No, because the client writes that header and can simply send `X-Forwarded-For: 127.0.0.1`
- [ ] Yes, as long as the endpoint also requires HTTPS
- [ ] No, but only because IPv6 clients could use `::1` instead
> The header is a claim, not a fact: anyone can type it into `curl`. A real loopback connection would show up in the socket's remote address, but this code isn't checking that. HTTPS only encrypts the forged header on its way in, and the IPv6 spelling is a side issue: the attacker doesn't need a different address when they can just write the expected one. Use authentication and a role check.

Q: Your team's staging server runs a copy of the app with the framework's debug mode switched on. It's "only for testing" and its URL isn't linked anywhere. What's the real risk?
- [ ] None, because staging has its own test database
- [ ] Only slower page loads, since debug mode turns off caching
- [ ] It's fine as long as `robots.txt` asks search engines not to index it
- [x] Its debug console can leak data or run code, so it needs the same protection as production
> Patreon's 2015 breach began with exactly this: a debug copy reachable from the internet, with an interactive console and real data. Staging copies often hold production data, secrets or both. Unlinked URLs are found by scanners and search engines like Shodan, and `robots.txt` is a polite request that attackers read as a list of interesting places to look.

Q: A service creates its private key file with `open(path, O_CREAT | O_WRONLY, 0666)`. Which change fixes the access control problem?
- [x] Create the file with mode `0600`, so only the owning service account can read it
- [ ] Rename the file to something less obvious, like `.cache_42`
- [ ] Encrypt the key with a password stored in the same directory
- [ ] Use mode `0644`, since nobody needs to write to it
> With the usual umask, `0666` makes the file readable by every user on the machine, and so does `0644`: removing write access doesn't remove read access. A hidden name is found by any `ls -a`, and a password stored next to the encrypted key is a key taped to the lock. Owner-only permissions are least privilege applied to the filesystem.
