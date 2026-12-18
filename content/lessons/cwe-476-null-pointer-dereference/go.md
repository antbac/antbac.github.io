<!--
Tested with Go 1.24.7: a nil dereference inside the handler is recovered by net/http (the client sees EOF, the server keeps running); the same dereference in a goroutine started by the handler ends the process with "panic: runtime error: invalid memory address or nil pointer dereference".
-->
# CWE-476
applicability: native
context: net/http handler with a background goroutine

## Vulnerable
```go
func sendReceipt(w http.ResponseWriter, r *http.Request) {
	order, _ := store.FindOrder(r.Context(), r.PathValue("id")) // nil, ErrNotFound for unknown ids
	go func() {
>>> 		mailer.Send(order.Email, "Your receipt") // panics outside the handler
	}()
	w.WriteHeader(http.StatusAccepted)
}
```

## Secure
```go
func sendReceipt(w http.ResponseWriter, r *http.Request) {
	order, err := store.FindOrder(r.Context(), r.PathValue("id"))
+++ 	if errors.Is(err, ErrNotFound) {
+++ 		http.NotFound(w, r)
+++ 		return
+++ 	}
+++ 	if err != nil {
+++ 		http.Error(w, "internal error", http.StatusInternalServerError)
+++ 		return
+++ 	}
+++ 	email := order.Email
	go func() {
		mailer.Send(email, "Your receipt")
	}()
	w.WriteHeader(http.StatusAccepted)
}
```

## Why
For an unknown ID, `FindOrder` returns a nil `*Order` and an error that the `_` throws away. `net/http` would have recovered a panic in the handler itself, but this one happens in a goroutine the handler started, and an unrecovered panic in any goroutine ends the program. One request with a made-up ID takes the whole server down.

## Fix
Check `err` before touching the result, turn "not found" into a 404, and copy what the background work needs before starting it. Long-lived goroutines (workers, queue consumers) need their own `recover()`, because `net/http`'s doesn't reach them.
