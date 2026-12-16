<!--
Tested with Go 1.24.7: the recursive parseGroup survives 4,000,000 nested "(" but 6,000,000 ends the process with "runtime: goroutine stack exceeds 1000000000-byte limit / fatal error: stack overflow"; a deferred recover() does not catch it. The depth-limited version parses "(red OR (blue AND big))" and returns "filter nested too deeply" for both inputs.
-->
# CWE-121
applicability: limited
context: Recursive descent parser

## Vulnerable
```go
// parseGroup is called after each "(" of a search filter such as
// "(red OR (blue AND big))" taken from the request body.
func (p *parser) parseGroup() (*Node, error) {
	n := &Node{}
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case '(':
			p.pos++
>>> 			child, err := p.parseGroup() // one stack frame per "(", no limit
			if err != nil {
				return nil, err
			}
			n.Children = append(n.Children, child)
		case ')':
			p.pos++
			return n, nil
		default:
			p.pos++ // words and operators omitted
		}
	}
	return n, nil
}
```

## Secure
```go
const maxDepth = 32

func (p *parser) parseGroup(depth int) (*Node, error) {
+++ 	if depth > maxDepth {
+++ 		return nil, errors.New("filter nested too deeply")
+++ 	}
	n := &Node{}
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case '(':
			p.pos++
+++ 			child, err := p.parseGroup(depth + 1)
			if err != nil {
				return nil, err
			}
			n.Children = append(n.Children, child)
		case ')':
			p.pos++
			return n, nil
		default:
			p.pos++
		}
	}
	return n, nil
}
```

## Why
Go can't smash its stack, but it can run out of it. Goroutine stacks grow on demand up to 1 GB, and a body of about 6 MB of `(` gets there. That's not a panic but `fatal error: stack overflow`: `recover()` can't catch it, and `net/http`'s per-request recovery doesn't help, so one request takes down the whole server.

## Fix
Count the depth and reject anything deeper than a real filter would ever be, and cap the body size with `http.MaxBytesReader`. Go's own standard library needed the same fix: Go 1.18.4 added depth limits to `go/parser` and `encoding/xml`.
