# CWE-59
applicability: native
context: net/http, serving files from a project's Git checkout

## Vulnerable
```go
func rawFile(w http.ResponseWriter, r *http.Request) {
	project, ok := requireMember(w, r)
	if !ok {
		return
	}
	name := r.URL.Query().Get("path")
	if !filepath.IsLocal(name) { // no "..", no absolute paths
		http.NotFound(w, r)
		return
	}
>>> 	http.ServeFile(w, r, filepath.Join(workspaceDir(project.ID), name))
}
```

## Secure
```go
func rawFile(w http.ResponseWriter, r *http.Request) {
	project, ok := requireMember(w, r)
	if !ok {
		return
	}
	root, err := os.OpenRoot(workspaceDir(project.ID))
	if err != nil {
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	defer root.Close()
+++ 	f, err := root.Open(r.URL.Query().Get("path")) // refuses links that leave root
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Mode().IsRegular() {
		http.ServeContent(w, r, st.Name(), st.ModTime(), f)
		return
	}
	http.NotFound(w, r)
}
```

## Why
`filepath.IsLocal` is purely lexical: it checks the string, not the file system. `http.ServeFile` then opens the joined path and follows any symlink in it, so a committed link `notes.txt -> /proc/self/environ` serves the process environment.

## Fix
`os.Root` (Go 1.24+) resolves the path one component at a time, relative to an open directory handle, and fails if `..` or any symlink would leave the root (absolute links are rejected outright). Because the check happens during the open itself, there is no gap in which a link could be swapped.
