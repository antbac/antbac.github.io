<!--
Sources (checked 2026-12):
- net/http/pprof: "typically only imported for the side effect of registering its HTTP handlers. The handled paths all begin with /debug/pprof/"; registers on http.DefaultServeMux; Cmdline, Profile, Symbol, Trace and the runtime/pprof profiles: https://pkg.go.dev/net/http/pprof
- expvar registers /debug/vars on DefaultServeMux and publishes cmdline (os.Args) and memstats: https://pkg.go.dev/expvar
- http.ListenAndServe: "The handler is typically nil, in which case DefaultServeMux is used": https://pkg.go.dev/net/http#ListenAndServe
- CVE-2019-11248, Kubernetes kubelet exposed /debug/pprof on its unauthenticated healthz port (fixed in 1.12.10, 1.13.8, 1.14.4, 1.15.0; mitigation: bind healthz to 127.0.0.1): https://github.com/kubernetes/kubernetes/issues/81023 , https://nvd.nist.gov/vuln/detail/CVE-2019-11248
Tested with Go 1.24.7 (httptest): the vulnerable DefaultServeMux server returns the full command line including -db-password=hunter2 at /debug/pprof/cmdline and a full goroutine dump at /debug/pprof/goroutine?debug=2. The secure public mux returns 404 for /debug/pprof/, /debug/pprof/cmdline, /debug/pprof/heap and /debug/vars and still serves "/"; the separate debug mux serves /debug/pprof/heap through pprof.Index.
-->
# CWE-284
applicability: native
context: net/http + net/http/pprof

## Vulnerable
```go
import (
	"log"
	"net/http"
>>> 	_ "net/http/pprof" // added while chasing a memory leak
)

func main() {
	http.HandleFunc("GET /{$}", home)
	http.HandleFunc("GET /api/orders", listOrders)
>>> 	log.Fatal(http.ListenAndServe(":8080", nil)) // nil means http.DefaultServeMux
}
```

## Secure
```go
import (
	"log"
	"net/http"
	"net/http/pprof"
)

func main() {
+++ 	mux := http.NewServeMux() // public routes only
	mux.HandleFunc("GET /{$}", home)
	mux.HandleFunc("GET /api/orders", listOrders)

	go func() { // profiling on loopback only; reach it through an SSH tunnel
+++ 		dbg := http.NewServeMux()
		dbg.HandleFunc("/debug/pprof/", pprof.Index)
		dbg.HandleFunc("/debug/pprof/profile", pprof.Profile)
+++ 		log.Println(http.ListenAndServe("127.0.0.1:6060", dbg))
	}()
+++ 	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

## Why
Importing `net/http/pprof` quietly registers `/debug/pprof/` on `http.DefaultServeMux`, and passing `nil` to `ListenAndServe` serves that same mux to the internet. Nobody decided to publish a debugging console; it came along with the import. Anyone can now fetch `/debug/pprof/cmdline` (the full command line, including any `-db-password=` flag), `/debug/pprof/goroutine?debug=2` (stack traces of every request in flight) and heap profiles, or keep the server busy with long CPU profiles and traces. Kubernetes shipped this exact mistake in the kubelet (CVE-2019-11248).

## Fix
The public server uses its own `ServeMux`, so nothing an imported package registers on `DefaultServeMux` (pprof, or `expvar`'s `/debug/vars`) is reachable from outside. The profiling handlers are registered by hand on a second mux that only listens on `127.0.0.1`. If profiling must be reachable remotely, put it behind real authentication, not behind an obscure port.
