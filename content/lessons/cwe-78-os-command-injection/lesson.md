# CWE-78
order: 9
name: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')
short: OS Command Injection
category: Injection
playground: cmd

## Summary
User input ends up in a command line that a shell runs, so `;`, `&&`, `|` or `$( )` start extra commands. A "ping a host" feature that runs `ping -c 1 <host>` will happily run `ping -c 1 8.8.8.8; cat /etc/passwd` if the "host" asks it to.

## Impact
The attacker runs any command on the server, with the app's privileges. It is also one of the weaknesses attackers exploit most often in the wild. In 2024 attackers used a command injection in Palo Alto's GlobalProtect VPN (CVE-2024-3400) to get root on the very firewalls that were supposed to keep them out.

## Prevention
- Avoid the shell: use a library API instead of calling an external program when possible.
- If you must run a program, pass arguments as an array (argv) with no shell, and use `--` before user values.
- Validate input against a strict allow-list (e.g. a hostname regex).
- Never build command strings with concatenation or interpolation.

## Quiz
Q: Which is safe?
- [ ] `os.system("ping -c 1 " + host)`
- [x] `subprocess.run(["ping", "-c", "1", "--", host])`
- [ ] `subprocess.run("ping -c 1 " + host, shell=True)`
> Both wrong options pass a single string to a shell, and the shell interprets `;`. With an argument array and no shell, `;` and `&&` are just characters inside one argument.

Q: Even with an argv array, what can still go wrong?
- [x] A value beginning with `-` may be read as an option (argument injection)
- [ ] The shell can still interpret `;` inside the value
> No shell is involved, but the program still parses its own arguments. For `ssh`, a "hostname" like `-oProxyCommand=...` is an option that runs a command. That's why validation and the `--` end-of-options marker still matter.
