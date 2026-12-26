<!--
  Sources:
  https://cwe.mitre.org/data/definitions/90.html (Improper Neutralization of Special Elements used in an LDAP Query)
  https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html (escape filter values and DN values with different rules; least privilege for the bind account; allow-list input)
  https://owasp.org/www-community/attacks/LDAP_Injection
  https://www.rfc-editor.org/rfc/rfc4515 (String Representation of Search Filters: * ( ) \ and NUL must be escaped as \2a \28 \29 \5c \00)
  https://www.rfc-editor.org/rfc/rfc4514 (String Representation of Distinguished Names: a different set of special characters)
  https://www.blackhat.com/presentations/bh-europe-08/Alonso-Parada/Whitepaper/bh-eu-08-alonso-parada-WP.pdf ("LDAP Injection & Blind LDAP Injection in Web Applications", Black Hat Europe 2008: paper by Chema Alonso, Rodolfo Bordón, Antonio Guzmán and Marta Beltrán, presented by Alonso and José Parada)
  https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax (ADSI, used by DirectorySearcher: escape * ( ) \ NUL and also / as \2f)
  https://docs.oracle.com/en/java/javase/21/docs/api/java.naming/javax/naming/directory/DirContext.html (search with filterExpr and filterArgs: {i} placeholders are escaped per RFC 2254)
  https://pkg.go.dev/github.com/go-ldap/ldap/v3#EscapeFilter
  https://ldap3.readthedocs.io/ (ldap3.utils.conv.escape_filter_chars)
  https://github.com/ldapts/ldapts (filter objects: AndFilter, EqualityFilter)
  https://www.openldap.org/software/man.cgi (ldap.h: ldap_bv2escaped_filter_value)
  Recent CVEs found while searching (Dec 2026, read from advisory/aggregator summaries; NVD itself was not reachable from this session):
  CVE-2026-44671 / GHSA-rxvx-hhpj-q6px (ZITADEL LDAP IdP: usernames placed in the search filter unescaped; no full auth bypass but blind
  injection with * ( ); CVSS 7.5; fixed in 3.4.10 and 4.15.0), CVE-2026-1498 (WatchGuard Fireware OS: unauthenticated LDAP injection that
  leaks data from the connected LDAP authentication server), CVE-2026-24130 (Moonraker ldap component: filter injection via the login endpoint),
  CVE-2026-49469 (GLPI: LDAP filter injection in the user import workflow).
-->
# CWE-90
order: 45
name: Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')
short: LDAP Injection
category: Injection

## Summary
Many companies keep their users in a directory: Microsoft Active Directory, OpenLDAP, FreeIPA. Applications talk to it with LDAP, and they find entries with a **search filter**, a small query language written in parentheses: `(&(objectClass=person)(uid=alice))` means "entries that are a person **and** have uid alice". Inside a filter, five characters are syntax rather than data: `*` (wildcard), `(` and `)` (grouping), `\` (escape) and the NUL byte. LDAP injection happens when an application builds a filter by gluing user input into a string, so those characters in the input change the query instead of being searched for.

A walk-through: a web app with "Sign in with your company account" first looks up the user's entry, then checks the password by binding as that entry. The lookup is written as `"(&(objectClass=person)(uid=" + username + "))"`. An attacker who types `adm*` into the username box turns the lookup into "any person whose uid starts with adm". If the app answers "unknown user" for one guess and "wrong password" for another, or simply takes longer when an entry was found, the attacker can now discover every account name a character at a time. Typing `jsmith)(telephoneNumber=0*` produces `(&(objectClass=person)(uid=jsmith)(telephoneNumber=0*))`, a perfectly valid filter that asks a yes/no question about an attribute the attacker was never meant to see. Repeat it for each next character and the attacker reads attributes out of the directory one character at a time. This is *blind* LDAP injection, presented by Chema Alonso and José Parada at Black Hat Europe 2008, and the form behind the ZITADEL and Moonraker advisories below.

The danger grows when the filter itself is the decision. An app that checks "is this user in the group they asked for?" with `(&(cn=` + group + `)(member=` + userDn + `))` answers *yes* for the group name `*` for any user who is listed as a member of at least one group. Distinguished names (DNs, such as `uid=alice,ou=people,dc=example,dc=com`) have their own, different special characters (`,` `+` `"` `\` `<` `>` `;` `=`, plus a leading space or `#` and a trailing space), so a value placed in a DN needs DN escaping, not filter escaping.

## Impact
Account and attribute enumeration (user names, e-mail addresses, phone numbers, group memberships, sometimes password hints or other sensitive fields the bind account can read), authorization checks that answer "yes" for a wildcard, matching a different entry than the user intended, and denial of service with very expensive filters such as `*a*b*c*d*e*`. Because the directory is often the company's central identity store, one injectable login form can map out the entire organisation. The filter text never reaches the server as text: the client library parses it into a binary structure first, and many libraries (ldap3, go-ldap and ldapts among them) reject unbalanced parentheses or trailing text, so a full password bypass is rarer than with SQL injection, but it happens where an application decides access from the search result alone.

LDAP injection keeps turning up in identity and network products. In 2026, ZITADEL (CVE-2026-44671, CVSS 7.5) placed usernames from its LDAP login flow into the search filter without escaping, allowing unauthenticated blind injection with `*`, `(` and `)`; Moonraker (CVE-2026-24130) had filter injection through its login endpoint; WatchGuard Fireware OS (CVE-2026-1498) let an unauthenticated attacker pull data out of the connected LDAP authentication server; and GLPI (CVE-2026-49469) let authenticated technicians and hotliners get past the default filter of its LDAP user import.

## Prevention
- Never build a filter by concatenating or formatting raw input. Use an API that keeps values out of the filter syntax: JNDI's `search(base, "(uid={0})", new Object[] { username }, controls)`, Spring LDAP's `LdapQueryBuilder`, or filter objects such as ldapts' `EqualityFilter`.
- Where you must build the string, escape every value with the library's filter escaper: Python ldap3 `escape_filter_chars()`, Go `ldap.EscapeFilter()`, OpenLDAP `ldap_bv2escaped_filter_value()`. If there is none (.NET's `DirectorySearcher`), write the RFC 4515 escaping: `*` to `\2a`, `(` to `\28`, `)` to `\29`, `\` to `\5c`, NUL to `\00`.
- Escape values that go into a DN with DN escaping (RFC 4514, e.g. ldap3 `escape_rdn()`), not filter escaping; the two sets of special characters differ.
- Validate input against what it should be: a username like `^[a-z0-9._-]{1,64}$` can't contain filter syntax in the first place. Treat this as an extra layer, not a replacement for escaping.
- Expect exactly one entry for a login lookup and fail otherwise, return the same error and timing for "no such user" and "wrong password", and rate-limit attempts, so a wildcard can't become an enumeration oracle.
- Bind the application with a least-privilege service account that can read only the attributes it needs, and set size and time limits on searches.

## Quiz
Q: Which characters must be escaped in a value placed inside an LDAP search filter?
- [ ] `'` and `"`, as in SQL
- [ ] `,`, `+`, `=` and `;`
- [x] `*`, `(`, `)`, `\` and the NUL byte
> RFC 4515 makes these five special in filters; they become `\2a`, `\28`, `\29`, `\5c` and `\00`. Quotes mean nothing to an LDAP filter, so SQL habits don't carry over. The comma, plus, equals and semicolon are special in distinguished names, which have their own escaping rules.

Q: A login form builds `(&(objectClass=person)(uid=` + username + `))` and binds with the supplied password, so the attacker still needs a real password. What can they still do by typing `adm*` and similar values?
- [x] Learn which account names exist, a character at a time, from differences in the error message or response time
- [ ] Nothing: without the password the injection has no effect
- [ ] Read the password hashes directly from the response
> The wildcard turns the lookup into a yes/no question, like a game of 20 Questions the directory can't refuse to play. Any observable difference between "found an entry" and "found nothing" becomes an oracle, the blind LDAP injection behind advisories such as ZITADEL's CVE-2026-44671. "No effect" ignores that oracle, and a login form doesn't echo directory attributes back, so the hashes stay where they are.

Q: An app checks group membership with `(&(cn=` + group + `)(member=` + userDn + `))`, where `group` comes from the request. What does the group name `*` do?
- [ ] It causes a syntax error, so access is denied
- [x] It matches any group the user belongs to, so the check passes for every user who is in at least one group
- [ ] It matches only a group literally named `*`
> Unescaped, `*` is a wildcard: `(cn=*)` is perfectly valid syntax and matches every group, so there's no error to save you. Only escaped, as `\2a`, does it search for a group literally named `*` and find none.

Q: Which Java call keeps the username out of the filter syntax?
- [ ] `ctx.search(base, "(uid=" + username.trim() + ")", controls)`
- [ ] `ctx.search(base, String.format("(uid=%s)", username), controls)`
- [x] `ctx.search(base, "(uid={0})", new Object[] { username }, controls)`
> JNDI replaces `{0}` with the argument after escaping it for the filter, the LDAP equivalent of a prepared statement. Trimming or `String.format` still splices raw input into the filter text.

Q: An application builds a DN as `"uid=" + username + ",ou=people,dc=example,dc=com"`. Is filter escaping the right fix?
- [x] No, a value inside a DN needs DN escaping (RFC 4514), which handles characters such as `,` `+` `=` that filter escaping leaves alone
- [ ] Yes, filter escaping makes any string safe for LDAP
- [ ] No, DNs can't be injected
> A username like `x,ou=admins` adds a new component to an unescaped DN, so DNs certainly can be injected, and filter escaping passes that comma straight through. Each part of LDAP has its own syntax, so escape for the place the value goes: ldap3 `escape_rdn()` for DNs, `escape_filter_chars()` for filters.
