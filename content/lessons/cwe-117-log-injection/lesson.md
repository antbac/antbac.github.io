<!--
  Sources:
  https://cwe.mitre.org/data/definitions/117.html (Improper Output Neutralization for Logs)
  https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html (sanitize event data against log injection: line breaks and delimiters; encode for the log format; "Parameterized logging alone does not prevent CR/LF log injection; use a structured encoder"; prefer structured formats such as JSON; limit the size of user input in log messages)
  https://owasp.org/www-community/attacks/Log_Injection (forged entries, terminal escape sequences, log viewers in browsers)
  https://dcid.me/texts/attacking-log-analysis-tools.html (incident: Daniel Cid, 2007: DenyHosts, Fail2ban and BlockHosts could be made to block addresses chosen by the attacker, because sshd logs attacker-supplied text and the tools' regexes matched it anywhere in the line; the value "all" made DenyHosts write "sshd: all" to hosts.deny; confirmed through search results only)
  https://nvd.nist.gov/vuln/detail/CVE-2007-4323 (DenyHosts 2.6, a closely related variant using the SSH client version string; not mentioned in the text)
  https://github.com/expressjs/morgan/security/advisories/GHSA-4vj7-5mj6-jm8m (CVE-2026-5078, June 2026: :remote-user written without neutralizing CR/LF, so a crafted Basic auth username forges access-log lines; 1.2.0 to 1.10.1, fixed in 1.11.0)
  https://github.com/expressjs/morgan/security/advisories/GHSA-jxfw-x594-9x9m (CVE-2026-15603, Aug 2026: the 1.11.0 escaping covered C0 controls, DEL and backslash but not U+0085, U+2028, U+2029; below 1.12.0, fixed in 1.12.0)
  https://github.com/expressjs/morgan/security/advisories/GHSA-9f6g-j8ch-79g4 (CVE-2026-87859, Sept 2026: escaping added in 1.11.0/1.12.0 covered control characters, Unicode line separators and backslashes but not the double quote that delimits combined-format fields; fixed in 1.12.1)
  https://docs.python.org/3/library/functions.html#repr (repr escapes non-printable characters)
  https://commons.apache.org/proper/commons-text/apidocs/org/apache/commons/text/StringEscapeUtils.html (escapeJava)
  https://pkg.go.dev/log/slog (JSONHandler)
  Log4j EncodingPatternConverter source (apache/logging-log4j2, 2.x): the CRLF option replaces only CR and LF with \r and \n.
  Tested locally (Dec 2026): the forged lines in the walk-through; Python repr() escapes \n, ESC, U+0085, U+2028 but not a double quote; JSON.stringify and pino 9 leave U+2028 and U+0085 raw; Go slog JSONHandler escapes U+2028 but leaves U+0085 raw; Go %q escapes all of them; less (default) shows ESC as a highlighted "ESC", -R drops non-colour sequences and -r passes them to the terminal.
  Log4Shell (CVE-2021-44228) is a different weakness (JNDI lookup in logged strings, CWE-917); it is only mentioned as a reminder that log messages carry attacker input.
-->
# CWE-117
order: 39
name: Improper Output Neutralization for Logs
short: Log Injection
category: Injection

## Summary
A log is your application's diary. You trust it because only the application writes in it. Except that it keeps quoting strangers word for word: usernames, URLs, browser names, search terms. If a stranger's words go in **unescaped**, the stranger can write diary entries of their own, in your application's handwriting.

It works because a typical text log is a file format with very simple rules: a line break ends an event, and spaces or quotes separate the fields. Everyone who reads the log relies on those rules, from `grep` and the alerting system to the person on call at 3 a.m. An attacker who gets a line break into a logged value gets to start a new event.

**Walk-through.** A login handler logs `login failed user=%s ip=%s`. Mallory tries to log in from `198.51.100.7`, and in the username field she sends this, with a real line break in the middle (`%0A` in the form data):

`nobody ip=203.0.113.9` + line break + `2026-12-15T02:13:07Z INFO login ok user=admin ip=10.0.0.5`

One failed login, but the log now has two lines:

`2026-12-15T02:13:07Z WARN login failed user=nobody ip=203.0.113.9`

`2026-12-15T02:13:07Z INFO login ok user=admin ip=10.0.0.5 ip=198.51.100.7`

The first line blames someone else's address. The second reports a *successful* admin login from inside your network, which never happened. Mallory's real address is still there, dangling off the end of the forged line, where a tired reader takes it for a glitch. Nobody broke into the log file. The application wrote every word itself.

Line breaks are the classic, but any character that means something to a reader of the log will do:

**Quotes and spaces** end a field early, so a parser reads the attacker's text as the *next* field. **Escape sequences** (starting with the ESC byte, `\x1b`) are commands to a terminal. Run `cat` or `tail` on the log and your own terminal obeys them, for example by erasing the line above. **Unicode line breaks** (`U+2028`, `U+2029` and `U+0085`) are ordinary characters to some programs and a new line to others. And **HTML** in a log entry becomes XSS if your web dashboard shows it unescaped.

One trap catches careful developers. `log.info("user {}", name)` *looks* like a prepared SQL statement, so it feels safe. It isn't the same thing. Parameterized logging stops the attacker's text from being read as the format string, but it pastes the value in as it is, line breaks and all.

## Impact
Log injection rarely lets an attacker in. It attacks your ability to notice them. Forged entries frame other users, send investigators the wrong way, and trip or drown out alerts. Once anyone could have written a line, the log is also poor evidence. It's hard to solve a crime when the burglar has been editing the security guard's notebook.

It gets worse when a *program* acts on the log. In 2007 the researcher Daniel Cid looked at DenyHosts, Fail2ban and BlockHosts, tools that read a server's SSH log and block addresses with too many failed logins. SSH servers log some of what a stranger sends before anyone has logged in, and the tools looked for their "failed login" text anywhere in the line. So an attacker could send text that *looked like* a failed login from any address they liked, and the tool would block that address. For DenyHosts he showed that the "address" could even be the word `all`. The tool dutifully wrote `sshd: all` to its block list and shut everyone out, administrators included. The bouncer was taking names from a list that the troublemaker could write on.

Escaping is also easy to get *almost* right. In 2026 **morgan**, a popular request logger for Express, needed three fixes in a row. The first (CVE-2026-5078) stopped line breaks in the Basic auth username from forging entries. The second (CVE-2026-15603) added the Unicode line breaks the first had missed. The third (CVE-2026-87859, fixed in 1.12.1) added the double quote, which had still let a value end its own field. If you write your own escaping, that is the list to beat.

## Prevention
- Prefer **structured logs**: one JSON object per line, with each value in its own field. Use `python-json-logger` or `structlog` in Python, `pino` in Node.js, `log/slog` with `JSONHandler` in Go, `logging.structured.format` in Spring Boot 3.4+, and Serilog or the JSON console formatter in .NET. The encoder escapes line breaks, quotes and ASCII control characters for you. (Many, including `JSON.stringify` and pino, leave `U+2028` and `U+0085` alone. That only matters if something downstream treats them as line breaks.)
- If you must write plain text, **escape** untrusted values: CR, LF, every other control character (including ESC), Unicode line separators, your field delimiters and the escape character itself. Go's `%q` does all of this and adds the quotes. Apache Commons Text's `escapeJava` does too, but you add the quotes yourself.
- Know the gaps in the convenient helpers. Python's `%r` escapes control characters and line breaks but picks its own quote character, so don't use it inside a field you already wrapped in `"`. Log4j's `%enc{...}{CRLF}` escapes CR and LF and nothing else. Logback's `%replace` is exactly as good as the regex you give it.
- Don't count on `{}` or `%s` placeholders to neutralize anything. They insert the value unchanged.
- Put the fields you rely on (timestamp, level, status, IP) *before* the untrusted ones, and put quotes around the untrusted ones.
- If a program reacts to your logs (blocking addresses, raising alerts), have it read a specific field of a structured event. Don't let it search for a phrase anywhere in the line.
- Cap the length of logged input. A 10 MB username shouldn't become a 10 MB log line.
- Escape again where logs are *viewed*: HTML-encode them in web dashboards, and read raw files with `less` instead of `cat`. By default `less` shows control characters as `ESC` or `^M`; its `-r` option sends them to your terminal after all.
- Keep logging libraries up to date. As morgan shows, their escaping is security code and gets security fixes.

## Quiz
Q: A Java service logs `log.warn("Failed login for {}", username)` using SLF4J. Is it safe from log injection?
- [ ] Yes, `{}` works like the `?` in a prepared statement
- [ ] Yes, because the message pattern is a constant
- [x] No, a line break in `username` still starts a new line in the log
- [ ] No, because the attacker can put `{}` in the username and read other variables
> The placeholder looks like a prepared statement but only does the pasting, not the protecting. A constant pattern is good practice, yet the danger here is in the *value*. A `{}` inside the value is harmless, because SLF4J only fills in placeholders found in the pattern. What's missing is an encoder: JSON output, or escaping the value first.

Q: To stop forged entries, a teammate logs `username.replace("\n", "")` in a plain-text log. What can an attacker still do?
- [x] Use other special characters, such as ESC sequences that hide lines in a terminal, or quotes and spaces that fake a field
- [ ] Nothing, without a line feed there is no log injection
- [ ] Send `\n` as a backslash and the letter n, which the log turns back into a line break
- [ ] Send two line feeds, because `replace` only removes the first one
> Removing the line feed stops the classic attack and leaves the rest of the family: carriage returns, ESC sequences, Unicode line breaks and field delimiters. A backslash followed by `n` is just two visible characters and starts no new line. "Only the first one" is true for JavaScript's `replace` with a string, but not in Python or Java, and fixing it wouldn't close the other holes. Escape *everything* that has a meaning in the format, or let a JSON encoder do it.

Q: An administrator runs `tail -f app.log`. An attacker's logged user agent contains the bytes `\x1b[1A\x1b[2K`. What happens?
- [ ] Nothing, terminals ignore bytes they can't print
- [ ] The previous entry is deleted from the log file
- [ ] The shell runs the text as a command
- [x] The terminal moves the cursor up a line and erases it, so the previous entry vanishes from the screen
> `ESC[1A` means "cursor up one line" and `ESC[2K` means "erase this line", and terminals follow such instructions wherever they come from. The file on disk still has the entry, and the shell never sees the text because `tail` only prints it. But the administrator who is *watching* has just missed something. Escape control characters when writing, and use `less` when reading.

Q: A script bans attackers: on every line containing `login failed`, it takes the first `ip=` and blocks that address. The lines look like `login failed user=%s ip=%s`, and all control characters are already stripped. Can Mallory get your office's address, `203.0.113.50`, banned?
- [ ] No, she can't start a new line, so she can't forge anything
- [x] Yes, by failing to log in as `x ip=203.0.113.50`
- [ ] No, the server fills in `ip=` itself, so it is always the real address
- [ ] Yes, but only by sending packets with a forged source address
> The line becomes `login failed user=x ip=203.0.113.50 ip=198.51.100.7`, and the script believes the first address it sees. The server's own `ip=` is honest, but it comes second. No line break and no network tricks needed: a space was enough, because spaces separate the fields. It's the same idea as the 2007 DenyHosts bug. Log the event as JSON and have the script read the `ip` field.

Q: Your team switches to a standard JSON logger that writes one object per line. What still needs attention?
- [ ] Nothing, log injection is now impossible everywhere
- [ ] Line breaks in values, because JSON strings can contain them as they are
- [x] The web dashboard that displays the values, which must still HTML-encode them
- [ ] Every value, which should be Base64-encoded before it is logged
> The encoder writes a line break as the two characters `\n` and escapes quotes, so a value can't leave its field or its line. (A raw line break inside a string isn't valid JSON.) That makes the *file* safe. When a dashboard decodes the value and puts it on a web page, `<script>` is `<script>` again. Base64 would protect the file too, along with protecting you from ever reading it.
