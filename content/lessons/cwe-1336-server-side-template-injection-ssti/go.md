# CWE-1336
applicability: native
context: net/http + html/template dashboard greeting

## Vulnerable
```go
type dashboard struct {
	User   *User   // ID, Email, PasswordHash, ...
	Config *Config // DatabaseURL, StripeKey, ...
}

func home(w http.ResponseWriter, r *http.Request) {
	greeting := r.URL.Query().Get("greeting")
>>> 	t, err := template.New("home").Parse("<h1>" + greeting + ", {{.User.Email}}</h1>")
	if err != nil {
		http.Error(w, "bad greeting", http.StatusBadRequest)
		return
	}
	t.Execute(w, dashboard{User: currentUser(r), Config: appConfig})
}
```

## Secure
```go
+++ var homeTmpl = template.Must(template.New("home").Parse(
+++ 	`<h1>{{.Greeting}}, {{.Email}}</h1>`))

func home(w http.ResponseWriter, r *http.Request) {
	greeting := r.URL.Query().Get("greeting")
	if greeting == "" {
		greeting = "Welcome"
	}
+++ 	data := struct{ Greeting, Email string }{greeting, currentUser(r).Email}
	if err := homeTmpl.Execute(w, data); err != nil {
		http.Error(w, "render failed", http.StatusInternalServerError)
	}
}
```

## Why
The query parameter becomes template source. Go templates can't run shell commands, but they can print anything reachable from the data: `?greeting={{.Config.StripeKey}}` or `{{.Config.DatabaseURL}}` puts the server's secrets on the page, and exported methods can be called too. `html/template` escapes the printed value but cannot stop the attacker choosing what to print.

## Fix
The template is parsed once from a constant, and the greeting is passed as data, so it is only ever printed (and HTML-escaped). The template also receives a small view struct with just the two strings it needs, not the user and config objects.
