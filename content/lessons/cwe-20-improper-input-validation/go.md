<!--
Sources (checked 2026-12):
- strconv.Atoi / ParseInt: on a syntax error the value is 0; on overflow "the returned value is the maximum magnitude integer of the appropriate bitSize and sign" together with ErrRange: https://pkg.go.dev/strconv#ParseInt
- The Go spec, integer overflow: "the result is computed modulo 2^n ... overflow does not cause a run-time panic": https://go.dev/ref/spec#Integer_overflow
- OWASP Input Validation Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html
Tested with Go 1.24.7 (httptest, price 20000 cents): the vulnerable handler accepts -5 (line total -100000), turns "abc", "", "7 TVs" and "1.5" into 0, and turns 99999999999999999999 into 9223372036854775807 whose line total wraps to -20000. The secure handler returns 400 for all of these, 0 and 101, and accepts 1, +3 and 100.
-->
# CWE-20
applicability: native
context: net/http + strconv

## Vulnerable
```go
func addToCart(w http.ResponseWriter, r *http.Request) {
	product, err := products.Get(r.Context(), r.FormValue("product_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
>>> 	qty, _ := strconv.Atoi(r.FormValue("quantity"))
	cartFor(r).Add(product, qty, product.PriceCents*int64(qty))
	http.Redirect(w, r, "/cart", http.StatusSeeOther)
}
```

## Secure
```go
func addToCart(w http.ResponseWriter, r *http.Request) {
	product, err := products.Get(r.Context(), r.FormValue("product_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	qty, err := strconv.Atoi(r.FormValue("quantity"))
+++ 	if err != nil || qty < 1 || qty > 100 {
		http.Error(w, "quantity must be a whole number from 1 to 100", http.StatusBadRequest)
		return
	}
	cartFor(r).Add(product, qty, product.PriceCents*int64(qty))
	http.Redirect(w, r, "/cart", http.StatusSeeOther)
}
```

## Why
`strconv.Atoi` accepts `-5`, so a cheap item at `quantity=-5` cancels out an expensive one. Throwing the error away with `_` makes it worse: `abc` and an empty field quietly become 0, and `99999999999999999999` comes back as the largest `int`, after which `price * qty` silently wraps around to a negative total, because Go integer overflow doesn't panic.

## Fix
Check the error *and* the business range before using the value. Out-of-range numbers set the error too, so the one `if` rejects garbage, negatives, zero and huge values with a 400. The upper bound also keeps the multiplication far from overflow.
