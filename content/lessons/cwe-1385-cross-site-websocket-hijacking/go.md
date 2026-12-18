# CWE-1385
applicability: native
context: net/http + gorilla/websocket

## Vulnerable
```go
var upgrader = websocket.Upgrader{
>>> 	CheckOrigin: func(r *http.Request) bool { return true },
}

func terminalWS(w http.ResponseWriter, r *http.Request) {
	user, err := sessionUser(r) // reads the session cookie
	if err != nil || !user.Admin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	go servePTY(conn, user)
}
```

## Secure
```go
+++ var allowedOrigins = map[string]bool{"https://admin.example.com": true}

var upgrader = websocket.Upgrader{
+++ 	CheckOrigin: func(r *http.Request) bool {
+++ 		return allowedOrigins[r.Header.Get("Origin")]
+++ 	},
}

func terminalWS(w http.ResponseWriter, r *http.Request) {
	user, err := sessionUser(r) // reads the session cookie
	if err != nil || !user.Admin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	go servePTY(conn, user)
}
```

## Why
`CheckOrigin` returning `true` turns off gorilla/websocket's only cross-site protection; this exact line was the nginx-ui bug (CVE-2026-34403). Any page an admin visits can open the terminal socket with their cookie and run commands.

## Fix
`CheckOrigin` now accepts only the admin console's exact origin, and `Upgrade` answers anything else with `403`. Leaving `CheckOrigin` unset would also be safe: the default rejects an `Origin` whose host differs from the request's `Host`.
