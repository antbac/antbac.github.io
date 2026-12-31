# CWE-307
applicability: native
context: net/http (limit.PerAccount counts requests for each account in Redis and answers 429 above the maximum)

## Vulnerable
```go
func routes(limit *Limiter) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("POST /code/send",
		limit.PerAccount("send", 3, time.Hour, http.HandlerFunc(sendCode)))
>>> 	mux.HandleFunc("POST /code/verify", verifyCode)
	return mux
}
```

## Secure
```go
func routes(limit *Limiter) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("POST /code/send",
		limit.PerAccount("send", 3, time.Hour, http.HandlerFunc(sendCode)))
+++ 	mux.Handle("POST /code/verify",
+++ 		limit.PerAccount("verify", 10, 24*time.Hour, http.HandlerFunc(verifyCode)))
	return mux
}
```

## Why
Somebody thought about abuse here: nobody can flood a customer with codes. But the guessing happens on the *other* route. An attacker asks for one code, well within the limit, and then sends as many guesses to `/code/verify` as the network allows. The WordPress plugin Login with OTP was fixed in this half-finished way, which earned it a second CVE in 2026.

## Fix
Both routes now have a limit, each with its own counter. The one on `/code/verify` counts guesses for the account across *all* codes, so asking for a new code doesn't bring new tries. The price is that a stranger can use up someone's 10 tries for the day, so offer another way to log in, such as a passkey. When you review a limit, start from the route where the secret is compared, and look for other routes that compare it too, such as an old API version or the mobile app's endpoint.
