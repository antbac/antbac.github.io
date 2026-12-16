# CWE-190
applicability: native
context: net/http

## Vulnerable
```go
func placeOrder(w http.ResponseWriter, r *http.Request) {
	acct := accountFrom(r.Context())
	p, err := products.Get(r.FormValue("product"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	qty, err := strconv.ParseInt(r.FormValue("qty"), 10, 64)
	if err != nil || qty <= 0 {
		http.Error(w, "bad quantity", http.StatusBadRequest)
		return
	}
>>> 	total := p.PriceCents * qty
	if acct.BalanceCents < total {
		http.Error(w, "insufficient funds", http.StatusPaymentRequired)
		return
	}
	acct.Debit(total)
	orders.Place(acct, p, qty, total)
}
```

## Secure
```go
const maxQuantity = 1000 // with prices below 10^12 cents, price*1000 fits in int64

func placeOrder(w http.ResponseWriter, r *http.Request) {
	acct := accountFrom(r.Context())
	p, err := products.Get(r.FormValue("product"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	qty, err := strconv.ParseInt(r.FormValue("qty"), 10, 64)
+++ 	if err != nil || qty < 1 || qty > maxQuantity {
		http.Error(w, "bad quantity", http.StatusBadRequest)
		return
	}
	total := p.PriceCents * qty
	if acct.BalanceCents < total {
		http.Error(w, "insufficient funds", http.StatusPaymentRequired)
		return
	}
	acct.Debit(total)
	orders.Place(acct, p, qty, total)
}
```

## Why
Go integers wrap without panicking. `ParseInt` accepts any `int64`, so with a price of 49,999 cents, `qty=184471130159699` makes `total` about −9.2 × 10^18; the balance check passes and `Debit` credits the account.

## Fix
`qty` is limited to what a real order can contain, and that limit (together with the bounded price) guarantees the product fits in `int64`. Where values can't be bounded that tightly, check before multiplying (`b != 0 && a > math.MaxInt64/b`, valid for non-negative values) or, for `uint64`, use `math/bits.Mul64` and treat a non-zero high word as overflow.
