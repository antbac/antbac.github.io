# CWE-915
applicability: native
context: net/http, encoding/json

## Vulnerable
```go
type User struct {
	ID            int64  `json:"id"`
	DisplayName   string `json:"display_name"`
	Bio           string `json:"bio"`
	Role          string `json:"role"`
	EmailVerified bool   `json:"email_verified"`
}

func updateProfile(w http.ResponseWriter, r *http.Request) {
	user, err := users.Get(r.Context(), sessionUserID(r))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
>>> 	if err := json.NewDecoder(r.Body).Decode(user); err != nil { // patch the stored user in place
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	users.Save(r.Context(), user)
	json.NewEncoder(w).Encode(user)
}
```

## Secure
```go
+++ type ProfileUpdate struct {
+++ 	DisplayName *string `json:"display_name"`
+++ 	Bio         *string `json:"bio"`
+++ }

func updateProfile(w http.ResponseWriter, r *http.Request) {
	user, err := users.Get(r.Context(), sessionUserID(r))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var in ProfileUpdate
	dec := json.NewDecoder(r.Body)
+++ 	dec.DisallowUnknownFields()
+++ 	if err := dec.Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
+++ 	if in.DisplayName != nil {
+++ 		user.DisplayName = *in.DisplayName
+++ 	}
+++ 	if in.Bio != nil {
+++ 		user.Bio = *in.Bio
+++ 	}
	users.Save(r.Context(), user)
	json.NewEncoder(w).Encode(map[string]string{"display_name": user.DisplayName, "bio": user.Bio})
}
```

## Why
Decoding JSON into the user loaded from the database is a popular Go shortcut for partial updates: fields missing from the body keep their stored values. But every exported field with a JSON tag is writable, so `{"bio": "hi", "role": "admin", "email_verified": true}` is saved as-is. Even `{"id": 1}` works, and `Save` then overwrites user 1's row with the attacker's profile. `encoding/json` also matches keys case-insensitively, so a blocklist that checks for `"role"` misses `"ROLE"`.

## Fix
The body is decoded into `ProfileUpdate`, which has only the two editable fields, so `role` and `id` have nowhere to land. `DisallowUnknownFields` turns any extra key into a 400 instead of silently dropping it, which makes probing visible. Pointer fields tell "not sent" apart from "set to empty", so partial updates still work. The response is a short map, not the whole `User`.
