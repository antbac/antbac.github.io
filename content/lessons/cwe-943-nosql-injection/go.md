# CWE-943
applicability: native
context: net/http + MongoDB Go driver

## Vulnerable
```go
func resetPassword(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var user User
>>> 	err := users.FindOne(r.Context(), bson.M{"resetToken": body["token"]}).Decode(&user)
	if err != nil {
		http.Error(w, "invalid or expired token", http.StatusBadRequest)
		return
	}
	newPassword, _ := body["newPassword"].(string)
	setPassword(r.Context(), user.ID, newPassword)
	w.WriteHeader(http.StatusNoContent)
}
```

## Secure
```go
+++ type resetRequest struct {
+++ 	Token       string `json:"token"`
+++ 	NewPassword string `json:"newPassword"`
+++ }

func resetPassword(w http.ResponseWriter, r *http.Request) {
	var body resetRequest
+++ 	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Token == "" || body.NewPassword == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var user User
	err := users.FindOne(r.Context(), bson.D{{Key: "resetToken", Value: body.Token}}).Decode(&user)
	if err != nil {
		http.Error(w, "invalid or expired token", http.StatusBadRequest)
		return
	}
	setPassword(r.Context(), user.ID, body.NewPassword)
	w.WriteHeader(http.StatusNoContent)
}
```

## Why
Decoding into `map[string]any` keeps `{"$ne": null}` as a `map[string]any`, which the driver marshals into an embedded document. The filter becomes `{resetToken: {$ne: null}}`, so any user with a pending reset matches.

## Fix
Decoding into a struct whose `Token` is a `string` makes `encoding/json` return an error for an object, number or array, and the empty-string check catches a missing field. The filter can then only hold a plain string.
