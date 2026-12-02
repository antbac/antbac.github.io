# Contributing

All lesson content is plain Markdown in `content/`. After editing, run:

```bash
node scripts/build.mjs
```

The script validates everything and regenerates `assets/data/content.js`. It fails with a clear message if something is malformed and warns about missing examples.

## Add a new language

Create `content/examples/<id>.md`:

````markdown
---
id: go
name: Go
ext: go
order: 6
frameworks: net/http, database/sql
memoryNote: Shown on "limited" examples — explain how memory bugs do/don't apply.
---

# CWE-89
applicability: native          # or "limited" if the runtime prevents the classic form
context: database/sql

## Vulnerable
```go
func findUser(db *sql.DB, name string) {
>>> 	q := "SELECT id FROM users WHERE name = '" + name + "'"
	db.Query(q)
}
```

## Secure
```go
func findUser(db *sql.DB, name string) {
+++ 	db.Query("SELECT id FROM users WHERE name = $1", name)
}
```

## Why
What's wrong and how an attacker abuses it (1–3 sentences, `inline code` allowed).

## Fix
Why the secure version works.
````

Rules:

- Prefix vulnerable lines with `>>> ` (these are the "correct answers" in *Spot the bug*).
- Prefix fixed lines with `+++ ` to highlight them.
- The highlighter knows `python`, `javascript`, `java`, `csharp`, `cpp`; add keywords for new languages in `assets/js/highlight.js` (the language `id` is used as the key).
- You can also split a language into several files: `content/examples/<id>/*.md`.

## Add a new weakness

Add a `# CWE-<id>` section to `content/cwes.md` (metadata lines `rank`, `name`, `short`, `category`, optional `score`, `kev`, `lastYear`, `playground`, and `extra: true` for a lesson outside the Top 25 — give it a rank above 25 so it sorts after the list; then `## Summary`, `## Impact`, `## Prevention` bullets and `## Quiz`). Then add examples for it in each language file.

Quiz format:

```markdown
Q: Question text?
- [ ] wrong answer
- [x] right answer
> Explanation shown after answering.
```

## Quality bar

- Realistic code a developer would actually write, using common frameworks.
- One weakness per snippet; keep them short (≈ 5–25 lines).
- The secure version must be correct and idiomatic — prefer framework features over hand-rolled fixes.
