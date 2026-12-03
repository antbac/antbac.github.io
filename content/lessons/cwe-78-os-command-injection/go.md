<!--
Sources (checked 2026-12):
- os/exec package docs ("intentionally does not invoke the system shell"): https://pkg.go.dev/os/exec
- OWASP OS Command Injection Defense Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
- CodeQL go/command-injection: https://codeql.github.com/codeql-query-help/go/go-command-injection/
Tested with Go 1.26 (httptest, ping replaced by a stub that echoes its arguments): host="8.8.8.8; touch <file>" creates the file in the vulnerable version and gets 400 in the secure one.
-->
# CWE-78
applicability: native
context: net/http + os/exec

## Vulnerable
```go
func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
>>> 	out, err := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
	if err != nil {
		http.Error(w, "ping failed", http.StatusBadGateway)
		return
	}
	w.Write(out)
}
```

## Secure
```go
var hostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
+++ 	if !hostname.MatchString(host) {
+++ 		http.Error(w, "invalid host", http.StatusBadRequest)
+++ 		return
+++ 	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
+++ 	out, err := exec.CommandContext(ctx, "ping", "-c", "1", "--", host).CombinedOutput()
	if err != nil {
		http.Error(w, "ping failed", http.StatusBadGateway)
		return
	}
	w.Write(out)
}
```

## Why
`exec.Command` on its own never uses a shell, but wrapping the command in `sh -c` brings it back. `?host=8.8.8.8; cat /etc/passwd` then runs two commands, and `&&`, `|`, `$( )` and backticks all work too.

## Fix
Pass the program and each argument separately to `exec.Command` / `exec.CommandContext`, so `host` reaches `ping` as one literal argument. The allow-list (which also rules out a leading `-`) and `--` stop option injection, and the context bounds how long the command can run.
