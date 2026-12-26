<!--
  Sources:
  https://cwe.mitre.org/data/definitions/643.html (Improper Neutralization of Data within XPath Expressions ('XPath Injection'))
  https://cheatsheetseries.owasp.org/cheatsheets/XPath_Injection_Prevention_Cheat_Sheet.html (bind variables, lxml keyword arguments, validation as a complement)
  https://owasp.org/www-community/attacks/XPATH_Injection and https://capec.mitre.org/data/definitions/83.html (XPath injection, ' or '1'='1 style bypass)
  https://www.w3.org/TR/1999/REC-xpath-19991116/ (XPath 1.0: "and" binds tighter than "or"; a string Literal is '...' or "..." with no escape for its own quote; variable references $name; no access control, any node is reachable)
  https://www.w3.org/TR/xpath20/#id-literals (XPath 2.0 added doubling a quote inside a literal; XPath 1.0 has nothing similar)
  https://seclists.org/bugtraq/2004/May/214 and https://wiki.owasp.org/index.php/Blind_XPath_Injection (Amit Klein, "Blind XPath Injection", Sanctum, May 2004: Booleanization and XPath crawling recover the whole document without knowing the query)
  https://lxml.de/xpathxslt.html (lxml: XPath variables as keyword arguments, e.g. count(//*[local-name() = $name]) with name="a")
  https://github.com/goto100/xpath/blob/master/docs/XPathEvaluator.md (npm xpath: xpath.parse(expr).select1({ node, variables }))
  https://docs.oracle.com/en/java/javase/21/docs/api/java.xml/javax/xml/xpath/XPathVariableResolver.html (Java: XPath.setXPathVariableResolver, resolveVariable(QName))
  https://gnome.pages.gitlab.gnome.org/libxml2/html/xpathInternals.html (libxml2: xmlXPathRegisterVariable, xmlXPathNewCString; the context owns registered values and frees them in xmlXPathFreeContext)
  https://pkg.go.dev/github.com/antchfx/xmlquery (Go: Find/FindOne panic on an invalid expression, Query/QueryAll return an error; no variable binding)
  https://learn.microsoft.com/en-us/dotnet/api/system.xml.xpath.extensions.xpathselectelement (.NET XPathSelectElement takes a string expression; variables need a custom XsltContext)
  https://github.com/expressjs/express/blob/master/lib/application.js (Express 5 defaults to the "simple" query parser: ?email=a&email=b gives an array, ?email[]=a gives a key named "email[]")
  Checked by running every example (Dec 2026): lxml 6.1.3, npm xpath 0.1.0 + @xmldom/xmldom 0.9.12, JDK javax.xml.xpath, libxml2 2.9.14, antchfx/xmlquery with xpath 1.4.0 (no variable support; Find panics on an invalid expression). The payloads in the lesson behave as described; lxml and the JDK do not put the expression in their error messages.
  Sources for the incidents in Impact:
  https://www.watchguard.com/wgrd-psirt/advisory/wgsa-2025-00025 (WatchGuard Fireware OS, CVE-2025-1545: XPath injection in Web CGI, remote unauthenticated attacker retrieves sensitive information from the Firebox configuration; only Fireboxes with at least one authentication hotspot; fixed in 2025.1.3, 12.11.5 and 12.5.14; credited to Exodus Intelligence; CVE record maps it to CWE-91, blind XPath injection)
  https://www.tenable.com/cve/CVE-2025-1545 (the CVE record)
  https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-fmc-xpathinj-COrThdMb.html (Cisco Secure Firewall Management Center, CVE-2025-20218: XPath injection in the web-based management interface, authenticated attacker with valid administrative credentials retrieves sensitive information from the device; published 14 August 2025, CWE-643, CVSS 4.9 PR:H)
  https://github.com/CVEProject/cvelistV5/blob/main/cves/2025/1xxx/CVE-2025-1545.json and https://github.com/CVEProject/cvelistV5/blob/main/cves/2025/20xxx/CVE-2025-20218.json (CVE records: descriptions, fixed versions, finder credit, publication dates; CVE-2025-1545 published 4 December 2025)
  https://github.com/dotnet/runtime/blob/main/src/libraries/System.Private.Xml/src/System/Xml/XPath/Internal/XPathParser.cs and .../Resources/Strings.resx (.NET: Xp_InvalidToken "'{0}' has an invalid token." quotes the whole expression; an unclosed string gives "This is an unclosed string." without it)
-->
# CWE-643
order: 50
name: Improper Neutralization of Data within XPath Expressions ('XPath Injection')
short: XPath Injection
category: Injection

## Summary
XML is still everywhere: configuration files, product catalogs, SAML assertions, SOAP messages, device settings, the small "database" a legacy app keeps in `users.xml`. Code finds things in it with **XPath**, a query language for XML trees: `/orders/order[@id='1001' and email='ann@example.com']` means "the order whose id attribute is 1001 and whose email element is ann@example.com". The text between the quotes is data; everything else is syntax. XPath injection happens when an application builds the expression by gluing user input into that string, so a `'` in the input ends the literal and the rest of the input becomes part of the query.

A walk-through: a shop lets guests track an order without an account. They type the order number and the e-mail address they ordered with, and the code runs `"/orders/order[@id='" + id + "' and email='" + email + "']"`, then shows the status and delivery address of the order it finds. Mallory types order `1001` and the e-mail `x' or '1'='1`. The expression becomes `/orders/order[@id='1001' and email='x' or '1'='1']`. In XPath, as in SQL, `and` binds tighter than `or`, so this reads "(id is 1001 and email is x) **or** true", which every order matches, and the page shows her the first customer's name and address. With `x' or @id='1002` she picks exactly which order she wants, and she never needed anyone's e-mail address.

When the page only says "found" or "not found", the query can still be turned into a yes/no oracle: `x' or @id='1002' and substring(email,1,1)='a` is found only if the e-mail of order 1002 starts with "a". Repeating the question a character at a time reads the whole value. Amit Klein showed in 2004 ("Blind XPath Injection") that because XPath can also ask about the structure itself, with `name()`, `count()` and positions such as `/*[1]/*[2]`, an attacker can crawl and recover the **entire** document this way without even knowing what the original query looked like. Unlike a database, an XML document has no tables, users or permissions: any query can reach any node, including the `<passwordHash>` or `<apiKey>` elements that happen to live in the same file.

Escaping by hand is harder than it looks. In XPath 1.0, which is what most libraries implement, a string literal has **no escape character**: a value in `'...'` simply cannot contain `'`, and doubling it up as in SQL (`''`) is not supported until XPath 2.0. The robust fix is the same as for SQL: keep the query constant and pass the value separately, as an **XPath variable** (`$email`) or by comparing in code.

## Impact
Authentication bypass when an XML file is the user store (`' or '1'='1` in the user name, or `' or ''='` in the password), reading other people's records, and, through blind injection, extracting every value in the document: password hashes, API keys, internal settings. Because the whole document is one undivided tree, one injectable lookup exposes everything stored next to the data it was meant to search. A stray quote usually makes the library throw, which already tells the attacker the input reached an XPath expression; and some libraries (.NET for many syntax errors) put the whole expression in the exception message, so an error page that prints exceptions hands the attacker the query's structure.

It still turns up in products that keep their configuration in XML. In 2025 WatchGuard disclosed an XPath injection in Fireware OS, the software of its Firebox firewalls (CVE-2025-1545, found by Exodus Intelligence) that let a remote, **unauthenticated** attacker pull sensitive information out of the device's configuration through its authentication or management web interface, on any Firebox with an authentication hotspot configured; the fixed releases are Fireware 2025.1.3, 12.11.5 and 12.5.14. The same year Cisco disclosed one in the web-based management interface of Secure Firewall Management Center (CVE-2025-20218), the console that manages Cisco's firewalls, through which an attacker with valid administrative credentials could retrieve sensitive information from the device. Both sit at the heart of a network's firewalls, whose configuration (VPN settings, user accounts, shared secrets) is exactly what an attacker most wants to read.

## Prevention
- Keep the XPath expression a constant and pass user values as **variables**: `$email` in the expression, the value bound separately. lxml: `tree.xpath("...[email=$email]", email=email)`; Java: `XPath.setXPathVariableResolver`; npm `xpath`: `xpath.parse(expr).select1({ node, variables })`; libxml2: `xmlXPathRegisterVariable`; Saxon and BaseX: external variables. A bound variable is always a value, whatever characters it contains.
- Where the library can't bind variables (Go's `antchfx/xmlquery`, .NET's `XPathSelectElement` without a custom `XsltContext`), select with a fixed expression such as `/orders/order` and compare attributes and text in code, or use LINQ to XML in .NET.
- Don't try to escape by hand: XPath 1.0 literals have no escape character, so a value that contains both `'` and `"` can only be written with `concat()`. If you truly must build the string, use a tested helper that produces a `concat()` expression, never `replace("'", "''")`.
- Validate input against what it should be as an extra layer: an order number like `^\d{1,10}$` can't contain a quote. It does not replace binding for free text such as names and e-mail addresses.
- Expect exactly the number of results you asked for (one order, one user) and fail otherwise; never show XPath exceptions or the expression to the client; give the same answer for "not found" and "wrong details", and rate-limit lookups so a blind yes/no oracle, which needs many requests per character, becomes slow to exploit.
- Don't keep secrets in the same XML document that user-driven queries run against: store credentials hashed and somewhere else, so an injection that reaches the whole tree finds nothing worth having.

## Quiz
Q: A guest order lookup runs `"/orders/order[@id='" + id + "' and email='" + email + "']"` and shows the first match. What does the e-mail `x' or '1'='1` with order `1001` do?
- [ ] Nothing: the e-mail doesn't match, so no order is found
- [ ] The XML parser rejects the quote, so the lookup fails safely
- [x] It shows the first order in the file, whoever it belongs to: `and` binds tighter than `or`, so the condition becomes "(id 1001 and email x) or true", which every order matches
- [ ] It only works if the XML file is stored in a database
> The input closes the string literal and adds `or '1'='1'`, using the original closing quote. Because `and` is evaluated before `or`, the whole predicate is true for every order and the code shows the first one in the file. `x' or @id='1002` would pick a specific order instead.

Q: A developer proposes escaping by replacing every `'` in the input with `''`, as for SQL. Why doesn't that work with a typical XPath 1.0 library?
- [ ] It does work; XPath and SQL share the same escaping rules
- [x] XPath 1.0 string literals have no escape mechanism, so `''` is not a quote inside a string; a value with both quote kinds can only be written with `concat()`, which is why binding a variable is the robust fix
- [ ] Because XPath ignores quotes entirely
- [ ] Because XPath only accepts double quotes
> Doubling a quote inside a literal was only added in XPath 2.0, and libxml2, lxml, the JDK, .NET and most JavaScript and Go libraries implement XPath 1.0. Pass the value as `$email` instead: a variable is never parsed, so no character in it needs escaping.

Q: The lookup page only ever answers "order found" or "no such order". Can an attacker still read e-mail addresses from the XML file?
- [ ] No: without the data on the page there is nothing to read
- [ ] Only if XPath error messages are shown
- [x] Yes: a payload such as `x' or @id='1002' and substring(email,1,1)='a` turns each request into a yes/no question, so the value can be read one character at a time (blind XPath injection)
- [ ] Only with XPath 2.0, which has regular expressions
> This is the Booleanization Amit Klein described in 2004. With `name()`, `count()` and positional steps the attacker can even walk the document's structure, so blind injection can recover every node in the file, not just the fields the query was about. Rate-limiting slows it down; binding variables stops it.

Q: Which change fixes the lookup most robustly?
- [ ] Removing `'` and `"` from the e-mail before building the expression
- [ ] Catching the exception that a stray quote causes and returning 404
- [x] Using a constant expression such as `/orders/order[@id=$id and email=$email]` and binding the two values as variables (or selecting `/orders/order` and comparing in code)
- [ ] Moving the XML file outside the web root
> Stripping characters breaks legitimate input (an Irish surname in a name lookup) and is easy to get wrong; catching exceptions only hides the payloads that are invalid, not the valid ones like `x' or '1'='1`. Moving the file doesn't change how the query is built. With a bound variable the e-mail can only ever be compared, never parsed.
