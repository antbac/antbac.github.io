<!--
  Sources:
  https://cwe.mitre.org/data/definitions/611.html
  https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
  Incident in Impact (Facebook OpenID XXE, reported by Reginaldo Silva):
  https://thehackernews.com/2014/01/facebook-hacker-received-33500-reward.html (November 2013, "Forgot your password" / OpenID, /etc/passwd read, short-term patch within 3.5 hours, reclassified as potential RCE, $33,500)
  https://www.securityweek.com/facebook-pays-33500-security-researcher-uncovering-bug
  https://www.theregister.co.uk/2014/01/24/facebook_bug_bounty_payout/
  https://threatpost.com/facebook-pays-33500-bounty-for-major-code-execution-flaw/103794
  https://sensepost.com/blog/2014/revisting-xxe-and-abusing-protocols/ (php://filter payload, libxml_disable_entity_loader(true) as the final fix)
  2025 KEV entries:
  https://nvd.nist.gov/vuln/detail/CVE-2025-58360 (GeoServer WMS GetMap XXE, CISA KEV 2025-12-11)
  https://github.com/advisories/GHSA-fjf5-xgmq-5525 (GeoServer advisory)
  https://nvd.nist.gov/vuln/detail/CVE-2025-2775 (SysAid On-Prem Checkin XXE, CISA KEV 2025-07-22)
  https://thehackernews.com/2025/05/sysaid-patches-4-critical-flaws.html
  https://advisories.gitlab.com/pkg/maven/fr.opensagres.xdocreport/fr.opensagres.xdocreport.document/CVE-2025-65482/ (XDocReport .docx XXE)
  https://pypi.org/project/defusedxml/
  https://gitlab.gnome.org/GNOME/libxml2 include/libxml/parser.h (XML_PARSE_NOENT/DTDLOAD/NONET/NO_XXE docs) and NEWS (2.13: NO_XXE added, HTTP off by default; 2.15: built-in HTTP client removed)
  https://github.com/dotnet/runtime src/libraries/System.Private.Xml/src/System/Xml/Core/XmlReaderSettings.cs (defaults: DtdProcessing.Prohibit, MaxCharactersFromEntities = 1e7)
  https://www.npmjs.com/package/libxmljs2 (README: "NO LONGER MAINTAINED")
-->
# CWE-611
order: 29
name: Improper Restriction of XML External Entity Reference
short: XML External Entities (XXE)
category: Files & Data

## Summary
XML has a feature almost nobody uses on purpose: a document can bring its own *Document Type Definition* (DTD), and the DTD can declare **entities**, named placeholders the parser fills in for you. `<!ENTITY co "Acme Ltd">` means every `&co;` becomes "Acme Ltd". Harmless. But an *external* entity says "go and fetch my value from this URI": `<!ENTITY x SYSTEM "file:///etc/passwd">`. If your parser obliges, the person who wrote the document decides which file or URL *your server* reads. It's like a mail-merge letter that says "insert the contents of the boss's desk drawer here", and an intern who does it without blinking.

Here's what the attacker sends. Your invoice API accepts XML and replies "Invoice created for *customer*". The attacker posts:

`<!DOCTYPE inv [<!ENTITY x SYSTEM "file:///app/.env">]><inv><customer>&x;</customer></inv>`

The parser reads `/app/.env`, swaps it in for `&x;`, and your API cheerfully answers "Invoice created for DATABASE_URL=postgres://admin:hunter2@…". Swap `file://` for `http://169.254.169.254/…` and the same trick makes your server call the cloud metadata endpoint for its credentials.

No echo, no problem (for the attacker). In *blind* XXE, the document loads a DTD from the attacker's site, which reads a file into one entity and then requests `http://attacker.example/?d=` followed by that content, so your server posts its own secrets out. And XML hides in places that don't say "XML" on the box: SOAP and SAML, RSS feeds, SVG images, and Office files (a `.docx` or `.xlsx` is just a ZIP full of XML).

## Impact
Reading local files (configuration, private keys, source code, cloud credentials), **server-side request forgery** through `http://` entities that reach internal services and metadata endpoints, and denial of service: the "billion laughs" document nests entities nine levels deep so a 1 KB request expands to gigabytes (CWE-776). Some stacks go further, such as PHP's `expect://` wrapper running commands.

A real case: in November 2013, Brazilian researcher Reginaldo Silva was poking at Facebook's "Forgot your password" flow and found that it handled OpenID, a login protocol that fetches and parses XML. Facebook's parser resolved external entities, so a crafted OpenID request made Facebook's server hand him the contents of its own `/etc/passwd`. Facebook shipped a short-term patch within hours, made `libxml_disable_entity_loader(true)` the permanent fix, and, after Silva described how it could be pushed through an administrative feature, rated it as potential remote code execution. In January 2014 he received $33,500, Facebook's biggest bug bounty up to then. One parser default, one very expensive afternoon.

It's not just history: in 2025 CISA added XXE bugs in SysAid On-Prem (CVE-2025-2775) and GeoServer (CVE-2025-58360) to its catalogue of vulnerabilities exploited in the wild.

## Prevention
- Disable DTDs entirely when you can (`disallow-doctype-decl` in Java, `DtdProcessing.Prohibit` in .NET). Business XML almost never needs an inline DTD, and no DTD means no entities to abuse, external or billion-laughs.
- If DTDs must stay, separately switch off external entities, external DTD loading, entity expansion, XInclude and network access (`XML_PARSE_NO_XXE` in libxml2 2.13+, `XmlResolver = null`, `resolve_entities=False`). Each parser has its own switches; the [OWASP XXE Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html) lists them per language.
- Prefer hardened wrappers such as Python's `defusedxml`, and don't assume defaults: they differ between libraries, versions, and even between Java's `DocumentBuilderFactory`, `SAXParserFactory` and `XMLInputFactory`.
- Beware flags whose names lie: libxml2's `NOENT` ("no entities") actually means *substitute* entities.
- Apply the same settings on every XML path: SAML, SOAP, SVG uploads, Office files, XSLT, not just the endpoint that obviously takes XML.
- Where you control the format, use JSON, which has no entities at all.
- Defence in depth: block outbound traffic from servers that don't need it, so blind exfiltration and SSRF go nowhere.
- Add a regression test that posts `<!ENTITY x SYSTEM "file:///etc/hostname">` and asserts the request is rejected or `&x;` stays unexpanded.

## Quiz
Q: What does `<!ENTITY x SYSTEM "file:///etc/passwd">` followed by `&x;` in the body ask the parser to do?
- [ ] Validate the document against a schema stored at `/etc/passwd`
- [ ] Nothing, because a DTD is just a comment for humans
- [x] Read `/etc/passwd` and insert its contents wherever `&x;` appears
- [ ] Attach `/etc/passwd` to the request so the server can check the user's password
> `SYSTEM` entities are fetched from a URI, and a parser that resolves them reads the file with the server's permissions and pastes it into the document, where the app may echo, store or log it. It isn't schema validation (that's a different mechanism), DTDs are instructions the parser follows rather than comments, and the file comes from the server's disk, not the client's.

Q: The server never shows any parsed values in its response. Is it safe from XXE?
- [x] No: an external DTD can put the file contents into a URL that the server itself requests from the attacker's host
- [ ] Yes, because the attacker can't see what was read
- [ ] Yes, as long as the response is JSON instead of XML
- [ ] Yes, if the endpoint requires a valid session
> Blind XXE uses the parser as the courier: one entity holds the secret and another requests `http://attacker.example/?d=` plus that secret. The response format doesn't matter because the data leaves by a different door. A login check only limits who can attack; in SysAid's case (CVE-2025-2775) the vulnerable endpoint didn't even require one. Stop resolving external entities, and block outbound traffic as a backup.

Q: Which is the most robust fix for Java's `DocumentBuilderFactory` when the application never needs DTDs?
- [ ] Remove the string `<!ENTITY` from the request body before parsing
- [ ] Wrap the parse in a try/catch and return a generic error
- [ ] Check that the `Content-Type` is `application/xml`
- [x] `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`
> Disallowing `DOCTYPE` rejects any document that declares a DTD, so there's nowhere to declare an entity. String filters are bypassed by sending the document as UTF-16 or by pointing to an attacker-hosted DTD, so `<!ENTITY` never appears in the request. A try/catch only hides errors after the file has been read, and the `Content-Type` header is set by the attacker.

Q: Your API only accepts JSON. Where could XML still reach an XML parser?
- [ ] Nowhere, if there are no XML endpoints
- [ ] Only through requests with `Content-Type: application/xml`
- [x] Uploaded `.docx`/`.xlsx` files, SVG images, SAML login responses and any SOAP or RSS integration
- [ ] Only in the browser, which is the client's problem
> Office documents are ZIPs of XML, SVG is XML, and SAML assertions are XML, and the server parses all of them. XDocReport's 2025 bug (CVE-2025-65482) was XXE triggered by an uploaded `.docx`, and Facebook's was hiding in an OpenID login flow. The header is irrelevant when the XML is inside a file.

Q: Why is the "billion laughs" document dangerous even with external entities disabled?
- [ ] It reads files through internal entities
- [ ] It only affects XML signature validation
- [x] Nested internal entities (`lol9` is ten `lol8`s, and so on) expand a tiny document into gigabytes of text, exhausting memory and CPU
> Billion laughs (CWE-776) needs no files or network, only entity expansion: nine levels of "ten of the previous" is a billion copies of "lol". Internal entities can't read files; that needs `SYSTEM`. Disabling DTDs stops it; otherwise keep the parser's expansion limits on (for example .NET's `MaxCharactersFromEntities`, or libxml2 without `XML_PARSE_HUGE`).
