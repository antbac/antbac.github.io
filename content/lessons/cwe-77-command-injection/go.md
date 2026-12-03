<!--
Sources (checked 2026-12):
- os/exec package docs: https://pkg.go.dev/os/exec
- OpenSSH ssh_config(5) ProxyCommand (run with the user's shell): https://man.openbsd.org/ssh_config#ProxyCommand
- OWASP OS Command Injection Defense Cheat Sheet (argument injection, "--"): https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
- CVE-2017-1000117 (the same -oProxyCommand trick through git's ssh:// URLs): https://nvd.nist.gov/vuln/detail/CVE-2017-1000117
Tested with Go 1.26 and OpenSSH 9.6p1: host="-oProxyCommand=touch <file>" creates the file in the vulnerable version; the secure version returns 400, and "--" alone also stops it (ssh then rejects the hostname).
-->
# CWE-77
applicability: native
context: os/exec + ssh (argument injection)

## Vulnerable
```go
func uptime(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
>>> 	out, err := exec.Command("ssh", "-o", "BatchMode=yes", host, "uptime").Output()
	if err != nil {
		http.Error(w, "check failed", http.StatusBadGateway)
		return
	}
	w.Write(out)
}
```

## Secure
```go
var hostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

func uptime(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
+++ 	if !hostname.MatchString(host) {
+++ 		http.Error(w, "invalid host", http.StatusBadRequest)
+++ 		return
+++ 	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
+++ 	out, err := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "--", host, "uptime").Output()
	if err != nil {
		http.Error(w, "check failed", http.StatusBadGateway)
		return
	}
	w.Write(out)
}
```

## Why
There's no shell here, yet `?host=-oProxyCommand=touch /tmp/pwned` is read by ssh as an *option*. ssh runs the ProxyCommand through a shell before it even connects, so the attacker runs any command they like. That's argument injection, a form of CWE-77.

## Fix
Validate the value against a strict format (or, better, an allow-list of servers you manage) so it can't start with `-`, and put `--` before it so ssh treats it as a host name, never an option.
