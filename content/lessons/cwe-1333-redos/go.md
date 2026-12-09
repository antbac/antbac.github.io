# CWE-1333
applicability: native
context: net/http + github.com/dlclark/regexp2

## Vulnerable
```go
>>> var slugRe = regexp2.MustCompile(`^([a-z0-9]+-?)*[a-z0-9]$`, regexp2.None)

func createPost(w http.ResponseWriter, r *http.Request) {
	slug := r.FormValue("slug")
>>> 	if ok, _ := slugRe.MatchString(slug); !ok {
		http.Error(w, "invalid slug", http.StatusBadRequest)
		return
	}
	savePost(slug, r.FormValue("body"))
}
```

## Secure
```go
+++ var slugRe = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`) // standard library: RE2, linear time

func createPost(w http.ResponseWriter, r *http.Request) {
	slug := r.FormValue("slug")
+++ 	if len(slug) > 80 || !slugRe.MatchString(slug) {
		http.Error(w, "invalid slug", http.StatusBadRequest)
		return
	}
	savePost(slug, r.FormValue("body"))
}
```

## Why
Go's own `regexp` can't backtrack, but `regexp2` is a backtracking engine (ported from .NET), chosen here for no reason the pattern needs. With the nested `([a-z0-9]+-?)*`, 22 letters and a `!` took about 0.4 seconds in our test, and each extra pair of letters multiplies that by four. The error, which would report a timeout, is thrown away, and no timeout is set anyway.

## Fix
The standard library `regexp` guarantees time linear in the input, and the rewritten pattern (each repetition starts with `-`) is unambiguous anyway. Only reach for `regexp2` when you need backreferences or lookaround, and then set `MatchTimeout` and handle the returned error.
