<!--
  Sources:
  https://cwe.mitre.org/data/definitions/117.html (Improper Output Neutralization for Logs)
  https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html (sanitize event data against log injection: line breaks and delimiters; encode for the log format; "Parameterized logging alone does not prevent CR/LF log injection; use a structured encoder"; prefer structured formats such as JSON; limit the size of user input in log messages)
  https://owasp.org/www-community/attacks/Log_Injection (forged entries, terminal escape sequences, log viewers in browsers)
  https://github.com/expressjs/morgan/security/advisories/GHSA-4vj7-5mj6-jm8m (CVE-2026-5078, June 2026: :remote-user written without neutralizing CR/LF, so a crafted Basic auth username forges access-log lines; 1.2.0 to 1.10.1, fixed in 1.11.0)
  https://github.com/expressjs/morgan/security/advisories/GHSA-jxfw-x594-9x9m (CVE-2026-15603, Aug 2026: the 1.11.0 escaping covered C0 controls, DEL and backslash but not U+0085, U+2028, U+2029; below 1.12.0, fixed in 1.12.0)
  https://github.com/expressjs/morgan/security/advisories/GHSA-9f6g-j8ch-79g4 (CVE-2026-87859, Sept 2026: escaping added in 1.11.0/1.12.0 covered control characters, Unicode line separators and backslashes but not the double quote that delimits combined-format fields; fixed in 1.12.1)
  https://docs.python.org/3/library/functions.html#repr (repr escapes non-printable characters)
  https://commons.apache.org/proper/commons-text/apidocs/org/apache/commons/text/StringEscapeUtils.html (escapeJava)
  https://pkg.go.dev/log/slog (JSONHandler)
  Log4j EncodingPatternConverter source (apache/logging-log4j2, 2.x): the CRLF option replaces only CR and LF with \r and \n.
  Tested locally (Dec 2026): Python repr() escapes \n, ESC, U+0085, U+2028 but not a double quote; JSON.stringify and pino 9 leave U+2028 and U+0085 raw; Go slog JSONHandler escapes U+2028 but leaves U+0085 raw; Go %q escapes all of them; less (default) shows ESC as a highlighted "ESC", -R drops non-colour sequences and -r passes them to the terminal.
  Log4Shell (CVE-2021-44228) is a different weakness (JNDI lookup in logged strings, CWE-917); it is only mentioned as a reminder that log messages carry attacker input.
-->
# CWE-117
order: 39
name: Improper Output Neutralization for Logs
short: Log Injection
category: Injection

## Summary
Logs are a file format too. A typical text log has one event per line, with fields separated by spaces or quotes, and everything that reads it (people running `grep` or `tail -f`, log shippers, SIEM rules, dashboards, the incident responder at 3 a.m.) trusts that structure. When an application writes a value it got from a request straight into a log line, the attacker gets to write part of that file, including the characters that define its structure.

A walk-through: a login handler logs `login failed user=%s ip=%s`. Mallory sends this username, with a real newline in the middle:

`nobody ip=203.0.113.9` + newline + `2026-12-15T02:13:07Z INFO login ok user=admin ip=10.0.0.5`

The log now holds two lines that look exactly like the application's own: a failed login for `nobody` and a *successful* admin login from an internal address that never happened. The real `ip=` of Mallory's request trails off the end of the forged line, where nobody looks. With enough of these she can bury her real activity, frame another user, or trip (or silence) alerting rules that count lines.

Newlines aren't the only dangerous characters. A double quote can end a quoted field early, so a parser that splits by field reads the attacker's text as the next field. ANSI escape sequences (starting with the ESC byte, `\x1b`) are run by the terminal of whoever `cat`s or `tail`s the log, and can hide lines, rewrite what was shown or change the window title. Unicode line breaks (`U+2028`, `U+2029` and the next-line character `U+0085`) end the line in some viewers and log processors. And logs shown in a web dashboard need HTML escaping like any other page.

A common misunderstanding: parameterized logging (`log.info("user {}", name)` in SLF4J, `%s` arguments in Python's `logging`) is *not* the log equivalent of a prepared SQL statement. It saves formatting work and keeps the attacker's text from being read as the format string, but it inserts the value as-is, newlines and all.

## Impact
Log injection rarely gets an attacker in on its own. What it attacks is your ability to see them: forged or hidden entries corrupt the audit trail you need after an incident, wrong data flows into alerting and fraud rules, and an admin's terminal or a log dashboard can be made to show something other than what happened (or, with an XSS in the viewer, run the attacker's script in an admin's session). Logs used as evidence lose their value once anyone could have written a line.

Even widely used loggers get this wrong. In 2026, **morgan**, the HTTP request logger used by countless Express apps, had to be fixed three times. CVE-2026-5078 (June): the `:remote-user` token wrote the username from the `Authorization` header without neutralizing CR/LF, so a crafted Basic auth header forged whole access-log lines; fixed in 1.11.0. CVE-2026-15603 (August): that new escaping covered ASCII control characters and backslashes but not the Unicode line breaks `U+0085`, `U+2028` and `U+2029`, so log processors that treat them as line ends could still be fed forged entries; fixed in 1.12.0. CVE-2026-87859 (September): even then the escaping didn't cover the double quote that delimits fields in the Apache combined format, so a `User-Agent` or `Referer` could still end its field early and shift what a field-based parser reads; fixed in 1.12.1. Escaping has to cover *every* character that has meaning in the output format, not just the obvious ones.

## Prevention
- Prefer structured logs: write each event as one JSON object per line with separate fields (Python `python-json-logger` or `structlog`, `pino` in Node.js, Go `log/slog` with `JSONHandler`, Spring Boot 3.4+ `logging.structured.format`, a JSON console formatter or Serilog in .NET). The encoder escapes newlines, quotes and ASCII control characters for you, and the attacker's text stays inside its own field. (Many JSON encoders, including `JSON.stringify` and pino, leave `U+2028` and `U+0085` as they are; that only matters if something downstream treats them as line breaks.)
- If you must write plain text, encode untrusted values for that format: escape CR, LF, all other control characters (including ESC), Unicode line and paragraph separators, the field delimiters and the escape character itself. Go's `%q` and Apache Commons Text `StringEscapeUtils.escapeJava` escape all of these, double quotes included (spaces stay as they are, so put the value in quotes if spaces separate your fields; `%q` adds them for you); Python's `%r` escapes the control characters and line breaks but picks its own quote character and leaves `"` unescaped, so don't use it inside a `"`-delimited field. In the logger's pattern, Logback's `%replace` applies a regex you write to every message, but Log4j's `%enc{...}{CRLF}` escapes only CR and LF, not ESC or other control characters.
- Don't count on parameterized logging, a `{}` placeholder or `%s` to neutralize anything: they insert the value unchanged.
- Quote or delimit untrusted fields and put them *after* the fields you rely on (timestamp, level, status, IP), so a value that breaks out can't impersonate them.
- Cap the length of logged user input. A 10 MB username shouldn't become a 10 MB log line.
- Escape for the place logs are viewed, too: HTML-encode in web log viewers, and view raw text logs with `less` (which by default shows control characters as `ESC` and `^M` instead of running them; `-r` passes them to the terminal, `-R` lets colour codes through) rather than `cat`.
- Keep up to date with your logging libraries and HTTP loggers; as morgan shows, their escaping is security code and gets security fixes.

## Quiz
Q: A Java service logs `log.warn("Failed login for {}", username)` using SLF4J. Is that safe from log injection?
- [ ] Yes, placeholders work like prepared statements and escape the value
- [x] No, the placeholder inserts the value unchanged, so a newline in `username` still starts a forged line
- [ ] Yes, as long as Logback is the backend
- [ ] No, but only because `{}` placeholders allow format-string attacks
> Parameterized logging only avoids building the string when the level is disabled and keeps the value from being treated as the message pattern. It doesn't encode anything, so CR, LF and escape sequences reach the log intact. You need an encoder (JSON output, or escaping such as Logback `%replace` or `StringEscapeUtils.escapeJava`) to neutralize them.

Q: Which payload in a logged `username` field is most useful for *forging an extra log entry* in a plain-text, one-event-per-line log?
- [ ] `admin' OR '1'='1`
- [ ] `<script>alert(1)</script>`
- [x] `x` followed by a line feed and a fake line such as `2026-12-15T02:13:07Z INFO login ok user=admin`
- [ ] A username of 10,000 `A` characters
> The line feed ends the real entry, and the text after it starts a new one that looks exactly like the application's own. The SQL and HTML payloads target other interpreters (although the HTML one matters if logs are shown in a web viewer without escaping), and a very long value is a nuisance, not a forged entry.

Q: An administrator runs `tail -f app.log` in a terminal. An attacker logged a user agent containing `ESC[1A ESC[2K` (bytes `\x1b[1A\x1b[2K`). What can happen?
- [ ] Nothing, terminals ignore bytes they don't recognise
- [x] The terminal executes the escape sequences, here moving the cursor up and erasing the previous line so that entry disappears from view
- [ ] The log file is truncated on disk
- [ ] The shell runs the text as a command
> ANSI escape sequences are instructions for the terminal. `ESC[1A` moves the cursor up a line and `ESC[2K` clears it, so the line above (perhaps the attacker's own suspicious request) vanishes from the admin's screen. The file on disk is unchanged and no command runs. Escape control characters before writing, and read logs with `less`, which shows them instead of running them.

Q: After the fixes in 1.11.0 and 1.12.0, morgan escaped control characters, Unicode line separators and backslashes in logged fields. Why was CVE-2026-87859 still possible?
- [ ] Because morgan didn't escape anything in the `Referer` header
- [ ] Because newlines were still allowed in the request URL
- [x] Because the double quote, which delimits fields in the combined log format, wasn't escaped, so a value could end its field early
- [ ] Because the fix only applied to Windows line endings
> The combined format wraps fields such as the user agent and referer in double quotes. An unescaped `"` lets the attacker close the field and have a field-based parser read their text as the next field. The lesson: neutralize every character that has meaning in the output format, delimiters included, or use a structured format whose encoder already does.

Q: Your team switches from plain-text logs to one JSON object per line written by a standard JSON logger. What does that change about log injection?
- [x] Newlines, quotes and control characters in values are escaped by the encoder, so a value can't create new entries or fields; viewers that render the values must still escape them for their own output
- [ ] Nothing, JSON logs are just as easy to forge
- [ ] Log injection becomes impossible everywhere, including in the web dashboard that displays the logs
- [ ] It only helps if every value is also Base64-encoded
> A JSON encoder writes `\n` as the two characters `\` and `n` and escapes `"` and control characters, so each event stays one line and every value stays in its own field. That fixes the log file itself. A dashboard that later puts those values into HTML still has to HTML-encode them, or the old problem comes back as XSS.
