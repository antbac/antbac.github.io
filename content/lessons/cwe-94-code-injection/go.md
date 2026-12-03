<!--
Sources (checked 2026-12):
- yaegi interp docs (Eval, Use(stdlib.Symbols), Options.Unrestricted for os/exec): https://pkg.go.dev/github.com/traefik/yaegi/interp
- go/parser.ParseExpr: https://pkg.go.dev/go/parser#ParseExpr ; go/ast: https://pkg.go.dev/go/ast
- html/template security model ("template authors are trusted"): https://pkg.go.dev/html/template
- OWASP Code Injection: https://owasp.org/www-community/attacks/Code_Injection
Tested with Go 1.26 + github.com/traefik/yaegi v0.16.3: the payload writes a file in the vulnerable version (os is available through stdlib.Symbols even without Unrestricted); the secure version computes 2*(3+4) - -1.5/3 = 14.5 and rejects the payload, calls, identifiers, strings and shifts.
-->
# CWE-94
applicability: native
context: yaegi Go interpreter

## Vulnerable
```go
import (
	"github.com/traefik/yaegi/interp"
	"github.com/traefik/yaegi/stdlib"
)

func calc(expr string) (any, error) {
	i := interp.New(interp.Options{})
>>> 	i.Use(stdlib.Symbols)                  // os, net/http, ...
>>> 	v, err := i.Eval(expr)
	if err != nil {
		return nil, err
	}
	return v.Interface(), nil
}
```

## Secure
```go
import (
	"errors"
+++ 	"go/ast"
+++ 	"go/parser"
	"go/token"
	"strconv"
)

func eval(e ast.Expr) (float64, error) {
	switch n := e.(type) {
	case *ast.BasicLit:
		if n.Kind == token.INT || n.Kind == token.FLOAT {
			return strconv.ParseFloat(n.Value, 64)
		}
	case *ast.ParenExpr:
		return eval(n.X)
	case *ast.UnaryExpr:
		if n.Op == token.SUB {
			v, err := eval(n.X)
			return -v, err
		}
	case *ast.BinaryExpr:
		x, err := eval(n.X)
		if err != nil {
			return 0, err
		}
		y, err := eval(n.Y)
		if err != nil {
			return 0, err
		}
		switch n.Op {
		case token.ADD:
			return x + y, nil
		case token.SUB:
			return x - y, nil
		case token.MUL:
			return x * y, nil
		case token.QUO:
			return x / y, nil
		}
	}
+++ 	return 0, errors.New("unsupported expression")
}

func calc(expr string) (float64, error) {
	if len(expr) > 200 {
		return 0, errors.New("expression too long")
	}
+++ 	e, err := parser.ParseExpr(expr)   // parse only, never run
	if err != nil {
		return 0, err
	}
+++ 	return eval(e)
}
```

## Why
Go has no `eval`, so apps that want one embed an interpreter such as yaegi. With `stdlib.Symbols` loaded, the "expression" `import "os"; var _ = os.WriteFile("/home/app/.ssh/authorized_keys", []byte("ssh-ed25519 AAAA... attacker"), 0o600)` runs on your server with its privileges; adding the unrestricted symbols also exposes `os/exec`.

## Fix
Don't run user input as code. `go/parser.ParseExpr` only builds a syntax tree, and `eval` accepts nothing but numbers, parentheses and four operators; calls, identifiers and imports are rejected. The same rule applies to templates: never pass user input to `template.Parse`, because template authors are trusted and can call the methods and functions you expose.
