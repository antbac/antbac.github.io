# CWE-918
applicability: native
context: net/http + net.Dialer

## Vulnerable
```go
func preview(w http.ResponseWriter, r *http.Request) {
	var req struct{ URL string `json:"url"` }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
>>> 	resp, err := http.Get(req.URL)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	json.NewEncoder(w).Encode(map[string]string{"title": extractTitle(resp.Body)})
}
```

## Secure
```go
// publicOnly runs after DNS lookup, on the exact IP the socket is about to connect to.
func publicOnly(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	ip := ap.Addr().Unmap() // ::ffff:127.0.0.1 -> 127.0.0.1
+++ 	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
+++ 		return fmt.Errorf("blocked destination %s", ip)
+++ 	}
	return nil
}

var safeClient = &http.Client{
	Timeout: 5 * time.Second,
+++ 	Transport: &http.Transport{DialContext: (&net.Dialer{Control: publicOnly}).DialContext},
}

func preview(w http.ResponseWriter, r *http.Request) {
	var req struct{ URL string `json:"url"` }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
+++ 	resp, err := safeClient.Get(req.URL)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	json.NewEncoder(w).Encode(map[string]string{"title": extractTitle(resp.Body)})
}
```

## Why
`http.Get` happily fetches `http://169.254.169.254/latest/meta-data/` (cloud credentials), `http://localhost:6379/` or any `10.x` host, and follows a public site's redirect to any of them.

## Fix
The dialer's `Control` hook sees the resolved IP, not the name, so `localhost`, `[::ffff:127.0.0.1]` and DNS rebinding all hit the same check. It runs on every connection, so redirect hops are checked too. `IsGlobalUnicast` rejects loopback and link-local; `IsPrivate` adds `10/8`, `172.16/12`, `192.168/16` and `fc00::/7`.
