<!--
Sources (checked 2026-12):
- os.Root / os.OpenInRoot (Go 1.24+): "If any component of a file name passed to a method of Root references a location outside the root, the method returns an error"; follows symlinks only if they stay inside the root; no protection against bind mounts: https://pkg.go.dev/os#Root
- Go blog, "Traversal-resistant file APIs" (Damien Neil, March 2025): https://go.dev/blog/osroot
- net/http ServeFile: "If the provided name is constructed from user input, it should be sanitized"; its ".." check only looks at r.URL.Path: https://pkg.go.dev/net/http#ServeFile
- path/filepath Join (cleans the result) and IsLocal (lexical only, ignores symlinks): https://pkg.go.dev/path/filepath
- OWASP Path Traversal: https://owasp.org/www-community/attacks/Path_Traversal
Tested with Go 1.24.7 (httptest): vulnerable handler returns a file two levels above the base for ?file=../../secret.env, /etc/passwd for ../../../../etc/passwd and through an in-base symlink to /etc; ?file=/etc/passwd gives 404 (Join keeps the base). Secure handler returns 404 for all of these, for "", "." and a directory, and still serves invoice-1042.pdf and sub/../invoice-1042.pdf.
-->
# CWE-22
applicability: native
context: net/http + os.Root (Go 1.24+)

## Vulnerable
```go
const baseDir = "/srv/app/files"

func download(w http.ResponseWriter, r *http.Request) {
>>> 	path := filepath.Join(baseDir, r.URL.Query().Get("file"))
>>> 	http.ServeFile(w, r, path)
}
```

## Secure
```go
var files *os.Root // opened once at startup: os.OpenRoot("/srv/app/files")

func download(w http.ResponseWriter, r *http.Request) {
+++ 	f, err := files.Open(r.URL.Query().Get("file")) // refuses names that leave the directory
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
+++ 	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}
```

## Why
`filepath.Join` cleans the path, which *applies* the `..` segments: `?file=../../../etc/passwd` becomes `/etc/passwd`. `http.ServeFile` only rejects `..` in the request's URL path, not in a query parameter, so it serves whatever file the name points to. (Unlike Python's `os.path.join`, Go's `Join` keeps the base for `/etc/passwd`, but `..` is enough.)

## Fix
An `os.Root` (Go 1.24+) only opens files beneath its directory: any name that climbs out with `..`, is absolute, or follows a symlink that points outside returns an error, and the checks happen as the file is opened, so they can't be raced. The regular-file check stops directory listings. On older Go versions, reject names where `filepath.IsLocal` is false before joining, which handles `..` and absolute paths but not symlinks.
