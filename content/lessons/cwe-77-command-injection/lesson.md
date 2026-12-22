<!--
  Sources:
  https://cwe.mitre.org/data/definitions/77.html (Command Injection; CWE-78 is a child of CWE-77)
  https://cwe.mitre.org/data/definitions/88.html (Argument Injection)
  https://git-scm.com/docs/git-clone (--upload-pack)
  https://man.openbsd.org/ssh_config#ProxyCommand (ProxyCommand runs a command)
  https://nvd.nist.gov/vuln/detail/CVE-2017-1000117 (git: "-oProxyCommand=" smuggled through an ssh:// URL)
  Sources for the incident in Impact (PHP-CGI on Windows, CVE-2024-4577, June 2024):
  https://devco.re/blog/2024/06/06/security-alert-cve-2024-4577-php-cgi-argument-injection-vulnerability-en/ (DEVCORE/Orange Tsai; bypass of CVE-2012-1823; Windows Best-Fit; Chinese and Japanese code pages; XAMPP on Windows vulnerable by default with those locales)
  https://nvd.nist.gov/vuln/detail/CVE-2024-4577 (PHP 8.1 before 8.1.29, 8.2 before 8.2.20, 8.3 before 8.3.8; Apache + PHP-CGI on Windows; Best-Fit replaces characters in the command line)
  https://www.bitsight.com/blog/cve-2024-4577-windows-encoding-gone-wrong (soft hyphen 0xAD not escaped, becomes "-")
  https://www.securityweek.com/php-patches-critical-remote-code-execution-vulnerability/ (reported to PHP on 7 May 2024, fixed 6 June 2024)
  https://www.helpnetsecurity.com/2024/06/13/cve-2024-4577-exploited/ (Imperva: TellYouThePass ransomware exploiting it from 8 June 2024)
  https://www.securityweek.com/ransomware-group-exploits-php-vulnerability-days-after-disclosure/
-->
# CWE-77
order: 23
name: Improper Neutralization of Special Elements used in a Command ('Command Injection')
short: Command Injection
category: Injection

## Summary
Command injection is the family name for one mistake: input that was supposed to be *data* gets read as *instructions* by whatever program receives it. The OS shell is the famous member (that's CWE-78), but the same thing happens with any program that has its own little language: `git`, `ssh`, `ffmpeg`, `tar`, a mail server talking SMTP, Redis, LDAP. Each one is a strict but literal-minded clerk that follows whatever the form says, including the parts a customer scribbled in the margin.

The most common modern form is *argument injection*. You've read the CWE-78 lesson, you've dropped the shell, and you pass a tidy argument array. But the program you start still reads its own arguments, and anything starting with `-` looks like an option to it.

A walk-through: a code-hosting app has an "Import repository" box and runs `git clone <url> <dir>` with an argument array. Alice pastes `https://github.com/alice/notes.git`. Mallory pastes this:

`--upload-pack=touch /tmp/pwned`

No shell is involved, so no `;` tricks are needed. Git simply sees an option telling it which program to run on the other end of the clone, and if the rest of the command line gives it something to clone from, it runs Mallory's program. Similarly, `ssh` given the "hostname" `-oProxyCommand=...` runs that command before it even connects. The fix is boring and effective: check that the value looks like what you expect (an `https://` URL on an allowed host, a plain hostname) and put `--` in front of it, which tells nearly every Unix tool "no more options after this point".

## Impact
It depends on the clerk you fooled. Through a tool's options an attacker may read or overwrite files (`tar` and `curl` have options for both), change where data is sent, or run programs outright (`git --upload-pack`, `ssh -oProxyCommand`). Through a protocol like SMTP or Redis they can add commands of their own, such as sending extra emails or rewriting keys. In many real cases, a "harmless" option is one hop away from running code on the server.

A real incident: in June 2024 DEVCORE researcher Orange Tsai disclosed CVE-2024-4577 in PHP running as CGI on Windows. Back in 2012, CVE-2012-1823 had shown that a query string starting with `-` was passed to `php-cgi` as command-line options, so `-d` could switch on settings that run attacker-supplied PHP. The fix made sure a hyphen from the URL could no longer reach `php-cgi` as an option. Twelve years later, the bypass was a lookalike: send a soft hyphen (byte `0xAD`) instead. It isn't a `-`, so nothing escaped it, but on systems using Chinese or Japanese code pages Windows' "Best-Fit" conversion helpfully turned it into a real `-` on its way into the command line. Default XAMPP installs on Windows with those locales were vulnerable. PHP shipped fixes on 6 June 2024, and Imperva saw the TellYouThePass ransomware gang exploiting the bug from 8 June. The check looked at the input; the program received something else.

## Prevention
- Pass data as separate arguments, never by building a command string, and prefer a native library over running an external tool.
- Put `--` before user-supplied values so they can't be read as options (for programs that support it).
- Validate against a strict allow-list format (an exact URL scheme and host, a hostname pattern) and reject values that start with `-`.
- Validate the value the program will actually receive: decode, normalise and convert encodings first, then check.
- Read the man page of every tool you call with user data, and look for options that run programs or write files (`--upload-pack`, `-oProxyCommand`, `--output`, `-d`).
- For text protocols (SMTP, Redis, LDAP), use a client library that encodes values, and reject CR/LF and other delimiters in user input.

## Quiz
Q: The server runs `subprocess.run(["git", "clone", repo_url, dest])` and Mallory sends `repo_url = "--upload-pack=touch /tmp/pwned"`. Is this a vulnerability?
- [ ] No: there's no shell, so there's nothing to inject into
- [x] Yes: argument injection, because git reads the value as an option naming a program to run
- [ ] Only on Windows, where arguments are re-parsed
- [ ] No: git checks that the URL starts with `https://`
> Avoiding the shell stops shell metacharacters, but `git` still parses its own options, and `--upload-pack` names a program for git to run. (With nothing else on the command line this exact call fails with "You must specify a repository", but the option runs the program as soon as git also gets a local repository to clone from. Relying on that luck isn't a defence.) It isn't Windows-specific, and git accepts local paths and many other URL forms. Validate the URL and put `--` before it.

Q: An app blocks any parameter that starts with `-` before passing it to a command-line tool. Why did the same idea fail for PHP-CGI on Windows in CVE-2024-4577?
- [x] A soft hyphen (`0xAD`) passed the check, and Windows' Best-Fit encoding conversion turned it into a real `-` before the program read it
- [ ] Attackers used a double hyphen `--`, which the check didn't catch
- [ ] The check was in JavaScript, so attackers simply disabled it in the browser
- [ ] PHP ignores the first character of every argument
> The check inspected one string and the program received another. A character conversion between the two produced the very `-` the check was there to block. `--` does start with `-`, so it would have been caught, and this was server-side, not a browser check. Validate what the program will actually see, prefer an allow-list of what *is* allowed, and keep user data from ever being positioned where options are parsed.

Q: How does CWE-77 relate to CWE-78?
- [ ] They're unrelated: CWE-77 is about databases
- [ ] CWE-77 is a specific kind of CWE-78
- [x] CWE-78 (OS command injection) is a specific kind of CWE-77
- [ ] They're two names for exactly the same thing
> CWE-77 covers injection into any command interpreter: git's options, an SMTP conversation, Redis. CWE-78 is the special case where that interpreter is the OS shell. Database queries have their own entry (CWE-89, SQL injection).
