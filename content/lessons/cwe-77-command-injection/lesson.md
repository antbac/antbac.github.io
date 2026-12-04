# CWE-77
order: 23
name: Improper Neutralization of Special Elements used in a Command ('Command Injection')
short: Command Injection
category: Injection

## Summary
The general form of command injection: input changes the meaning of a command sent to *any* interpreter, not just the OS shell. That includes a `git` or `ffmpeg` argument list, an SMTP conversation, and LDAP or Redis commands. The most common modern form is *argument injection*: you avoided the shell, but input that starts with `-` is read as an option.

## Impact
Depends on the interpreter: reading or writing files, tampering with data, or running code (e.g. `git` options like `--upload-pack`). In 2024, PHP-CGI on Windows (CVE-2024-4577) let attackers pass options to PHP by sending a soft hyphen that Windows converted into a real `-`. It reopened a 12-year-old bug (CVE-2012-1823) whose fix blocked `-` but not its lookalike.

## Prevention
- Pass data as separate, typed arguments — never by building a command string.
- Validate input against a strict allow-list format, and reject leading `-`.
- Use `--` to mark the end of options before user-provided values.
- Prefer native libraries over invoking external tools.

## Quiz
Q: `subprocess.run(["git", "clone", repo_url])` with `repo_url = "--upload-pack=touch /tmp/pwned"`. Vulnerable?
- [x] Yes — argument injection: the value is parsed as an option
- [ ] No — no shell is involved
> Avoiding the shell stops shell metacharacters, but `git` still parses its own options, and `--upload-pack` names a program for git to run. (With nothing else on the command line this exact call fails with "You must specify a repository", but the option runs the program as soon as git also gets a local repository to clone from.) Validate the URL and put `--` before it.

Q: How does CWE-77 relate to CWE-78?
- [x] CWE-78 (OS command injection) is a specific kind of CWE-77
- [ ] CWE-77 is a specific kind of CWE-78
- [ ] They're unrelated
> CWE-77 covers injection into any command interpreter. CWE-78 is the special case where that interpreter is the OS shell.
