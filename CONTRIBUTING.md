# Contributing

All lesson content is plain Markdown in `content/`; the site reads it from the generated `assets/data/content.js`.

## Workflow

1. Edit `content/cwes.md` (weakness text, quizzes) or `content/examples/<lang>.md` (code examples).
2. Rebuild and validate:

   ```bash
   node scripts/build.mjs
   ```

   It fails with the file and the reason if something is malformed, warns about gaps (such as a CWE with no example in some language), and regenerates `assets/data/content.js`.
3. Preview: `python3 -m http.server 8000`, then open <http://localhost:8000/#/cwe/89/python> (any `#/cwe/<id>/<lang>`). Try *Spot the bug*, the quiz and, where present, the payload lab.
4. Commit the Markdown **and** the regenerated `assets/data/content.js` together. CI runs `node scripts/build.mjs --check`, which fails if they don't match. Never edit `content.js` by hand.

HTML comments (`<!-- ... -->`) are stripped before parsing, so you can leave notes for other contributors anywhere in the Markdown.

## Edit an existing lesson

- Weakness text and quiz: the `# CWE-<id>` section in `content/cwes.md`.
- Code example for one language: the `# CWE-<id>` section in `content/examples/<lang>.md`.

Sections appear in the same order in every file (by rank), so searching for `# CWE-89` finds the right place.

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
- The text after the opening ```` ``` ```` is for editors only; highlighting uses the language `id`. The highlighter knows `python`, `javascript`, `java`, `csharp`, `cpp`; add a keyword list for a new language in `assets/js/highlight.js` (the build warns if it is missing).
- You can also split a language into several files: `content/examples/<id>/*.md` (no front matter, just `# CWE-` sections).

Front matter fields (all on one line each):

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | URL segment and highlighter key, e.g. `python` |
| `name` | yes | Display name |
| `ext` | no | File extension (defaults to `id`); included in the data, not currently displayed |
| `order` | no | Position in the language picker (number, default 99) |
| `frameworks` | no | Frameworks the examples use; included in the data, not currently displayed |
| `memoryNote` | no | Shown on examples marked `applicability: limited` |

Example section fields (lines directly under `# CWE-<id>`):

| Field | Meaning |
|---|---|
| `applicability` | `native` (default) or `limited` — the runtime prevents the classic form |
| `context` | Short note on the setting, e.g. the framework used |

Allowed headings in an example section: `## Vulnerable`, `## Secure`, `## Why`, `## Fix` — all four are required.

## Add a new weakness

Add a `# CWE-<id>` section to `content/cwes.md`, placed by rank, then add an example for it in every language file.

Metadata lines directly under the heading:

| Field | Required | Meaning |
|---|---|---|
| `rank` | yes | Integer position; unique. Extra lessons use a rank above 25 so they sort after the list |
| `name` | yes | Official CWE name |
| `short` | yes | Short title used on cards and tabs |
| `category` | yes | Groups cards in the filter. Reuse an existing one; a new category also needs a hint in `HINTS` in `assets/js/app.js` (the build warns otherwise) |
| `score`, `kev`, `lastYear` | no | Top 25 score, KEV count (integer), previous year's rank (`N/A` = new to the list) |
| `playground` | no | Payload lab id: `sqli`, `xss`, `path`, `cmd` or `ssrf` (see `window.SCAPlaygrounds` in `assets/js/playgrounds.js`) |
| `extra` | no | `true` for a lesson outside the Top 25 (shown as "Extra") |

Then the sections `## Summary`, `## Impact`, `## Prevention` (a `- ` bullet list) and `## Quiz`, all required.

The build rejects unknown field names and headings, so a typo can't silently drop content.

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
