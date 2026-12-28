# CWE-208
applicability: native
context: net/http webhook receiver (GitLab secret token)

## Vulnerable
```go
var webhookSecret = os.Getenv("GITLAB_WEBHOOK_SECRET")

func gitlabHook(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get("X-Gitlab-Token")
>>> 	if token != webhookSecret {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	startDeployment(r.Body)
	w.WriteHeader(http.StatusAccepted)
}
```

## Secure
```go
var webhookSecret = []byte(os.Getenv("GITLAB_WEBHOOK_SECRET"))

func gitlabHook(w http.ResponseWriter, r *http.Request) {
	token := []byte(r.Header.Get("X-Gitlab-Token"))
+++ 	if subtle.ConstantTimeCompare(token, webhookSecret) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	startDeployment(r.Body)
	w.WriteHeader(http.StatusAccepted)
}
```

## Why
Go's string comparison exits at the first differing byte. This is the same bug as Coolify's CVE-2026-27882: an unauthenticated attacker times forbidden responses to recover the webhook secret, then sends forged push events that start deployments.

## Fix
`subtle.ConstantTimeCompare` (in `crypto/subtle`) touches every byte and returns 1 only on an exact match. It returns 0 immediately when the lengths differ, which reveals only the length, so use a long, fixed-length random secret. Refuse to start if the variable is missing: two empty values are equal, so an empty secret would let in every request without a token. For HMAC signatures, use `hmac.Equal`.
