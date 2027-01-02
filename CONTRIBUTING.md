# Contributing

All lesson content is plain Markdown in `content/`; the site reads it from the generated `assets/data/content.js`.

Read "Workflow" and "Text and file rules" first, then the section for what you want to do:

- Lessons: [edit one](#edit-an-existing-lesson), [add one](#add-a-new-weakness), [add a code example](#add-a-code-example), [add a category](#categories)
- [Add a language](#add-a-new-language)
- Site code: [how it fits together](#change-the-sites-code), [add a payload lab](#add-a-payload-lab)
- [Build scripts, validation and CI](#change-the-tooling)

## Where things live

```
content/
  languages/<lang>.md               one per language: front matter only (see "Add a new language")
  categories.md                     the lesson categories and their hints (see "Categories")
  lessons/cwe-<id>-<slug>/          one folder per weakness, e.g. lessons/cwe-89-sql-injection/
    lesson.md                       weakness text: Sources comment, metadata, Summary, Impact, Prevention, Quiz
    python.md, javascript.md, …     the code example for each language, named after its language id
```

Every lesson file has the same `# CWE-<id>` heading as its folder (as its first line, or right after a leading `<!-- ... -->` comment), so searching for `# CWE-89` finds all of them. The folder's slug is free text for humans (usually the lesson's `short` title); only the `cwe-<id>` prefix is used (the id without leading zeros). Lesson order on the site comes from `order` in `lesson.md`, not from folder names. The build rejects any other file or folder in `content/`, except hidden ones such as `.DS_Store`, which it ignores.

## Workflow

1. Edit the files for the lesson in `content/lessons/cwe-<id>-<slug>/`.
2. Rebuild and validate:

   ```bash
   node scripts/build.mjs
   ```

   It fails with the file and the reason if something is malformed, warns about gaps (such as a CWE with no example in some language — add `--verbose` to list each missing file), and regenerates `assets/data/content.js`. When you add a lesson or example, also update the "N lessons, M interactive exercises" totals in `README.md`; the build warns when they don't match.
3. Preview: `node scripts/serve.mjs` (or `npm start`, or `python3 -m http.server 8000`), then open <http://localhost:8000/#/cwe/89/python> (any `#/cwe/<id>/<lang>`). Try *Spot the bug*, the quiz and, where present, the payload lab. Optionally run `node scripts/smoke.mjs`, which solves every lesson's exercise and quiz in every language in a headless browser and reports page errors and broken quizzes, payload labs or navigation (needs Playwright once: `npm install --no-save --no-package-lock playwright@1.63.0 && npx playwright install chromium`). CI runs it on every push and pull request anyway.
4. Before committing, `npm test` (no install needed) runs the same checks as CI's check job: `node scripts/build.mjs --check` and the tooling self-test.
5. Commit the Markdown **and** the regenerated `assets/data/content.js` together. CI runs `node scripts/build.mjs --check`, which fails if they don't match, and the smoke test. Never edit `content.js` by hand.

**Merge conflicts:** `content.js` holds all lessons on one line, so it conflicts whenever two branches change content. Don't resolve it by hand: resolve the files in `content/`, run `node scripts/build.mjs` (it overwrites the conflicted `content.js`) and commit the result. If both branches added a lesson, the build also reports a duplicate `order` and an outdated lesson total in `README.md`.

## Text and file rules

These apply to every file in `content/`; the build rejects what breaks them, unless noted.

**Text** (Summary, Impact, Prevention bullets, quiz text, Why, Fix, `memoryNote`) supports a small subset of Markdown:

- `` `inline code` ``, `**bold**`, `*italic*` and `[text](https://…)` links (absolute `http(s)` URLs only).
- A blank line starts a new paragraph; other line breaks become spaces.
- Nothing else: no lists, headings, quotes, tables, horizontal rules, code blocks or images inside the text, no `_underscore_` emphasis, no `~~strikethrough~~`, no `\*` backslash escapes, no bare URLs or `[text][1]` links, and no HTML entities such as `&lt;` (type the character itself). HTML tags are not rejected, but they show up literally.
- In a link's URL, write `(` and `)` as `%28` and `%29`.
- Close every `` ` ``, `**` and `*` in the paragraph that opens it, and don't put a bare `*` inside bold text (inside `` `code` `` it is fine).

`name`, `short`, `context` and the category hints are plain text; the build rejects inline code, bold and links in them.

**Files** end with a single newline and have no trailing spaces or tabs; the repository's `.editorconfig` sets most editors up to do this for you. Line endings may be LF or CRLF. The build also rejects leftover merge conflict markers (`<<<<<<<`) and invisible characters such as non-breaking spaces, soft hyphens and control characters, which tend to come along with pasted code.

**HTML comments** (`<!-- ... -->`) are stripped before parsing, so you can leave notes for other contributors anywhere outside a code block (every `lesson.md` keeps its sources in one at the top; see "Add a new weakness"). Inside a code block they would vanish from the example, so the build rejects them there, as it does a comment that is never closed.

## Edit an existing lesson

- Weakness text and quiz: `content/lessons/cwe-<id>-<slug>/lesson.md`.
- Code example for one language: `content/lessons/cwe-<id>-<slug>/<lang>.md`.

## Start from a template

`scripts/new-lesson.mjs` creates the files with every field and heading in place, so you don't have to copy the formats below by hand:

```bash
node scripts/new-lesson.mjs 601 open-redirect   # new lesson folder: lesson.md + an example file per language
node scripts/new-lesson.mjs 89 go               # add go.md (or any listed languages) to the existing CWE-89 folder
```

It fills in the next free `order`, lists the existing categories in a comment, and never overwrites a file. The templates are deliberately incomplete: `node scripts/build.mjs` fails and lists each field, section and code block that still needs writing, so an unfinished lesson can't be shipped by accident. Delete the example files for languages you aren't writing yet; a missing example is only a warning.

## Add a code example

Create `content/lessons/cwe-<id>-<slug>/<lang>.md` (or run `node scripts/new-lesson.mjs <id> <lang>`), where `<lang>` is a language id from `content/languages/`:

````markdown
# CWE-89
applicability: native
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
- A marker goes at the very start of the line, before the code's indentation.
- Mark only lines that contain code; a marker on an empty line is rejected, and so is `>>> ` on a line with only brackets or a comment, because picking any one marked line solves the exercise.
- Indent code with spaces, except Go, which is indented with tabs as `gofmt` does (`TAB_INDENTED` in `scripts/lib/project.mjs`); the build rejects the other kind of indentation, which usually means code was pasted from somewhere else.
- The marker is followed by one space, then the line as written. Use `>>> ` only in *Vulnerable* and `+++ ` only in *Secure*; the build rejects a marker in the wrong block or without its space.
- The code must be syntactically complete. The build rejects a JavaScript example that Node can't parse (`import`, `export` and top-level `await` or `return` are fine), and warns about unbalanced brackets in the other languages (see `scripts/lib/syntax.mjs`). Nothing checks that the code compiles or runs.
- *Vulnerable* and *Secure* contain only the one code block, which neither starts nor ends with a blank line, and the two blocks must differ. Put explanations in *Why* and *Fix*.
- Open both code blocks with ```` ``` ```` followed by the language `id` (```` ```python ````, ```` ```javascript ````, …; plain-C examples in `cpp.md` may use ```` ```c ````, see `FENCE_ALIASES` in `scripts/lib/project.mjs`); the build rejects any other tag. The tag is for editors and GitHub's preview; the site's highlighting uses the language `id`. The highlighter knows `python`, `javascript`, `java`, `csharp`, `cpp`, `go`, `php`; add a keyword list for a new language in `assets/js/highlight.js` (the build warns if it is missing).

Example section fields (lines directly under `# CWE-<id>`):

| Field | Meaning |
|---|---|
| `applicability` | `native` (default) or `limited` — the runtime prevents the classic form; shows the language's `memoryNote`, which must then exist |
| `context` | Short note on the setting, e.g. the framework used |

Allowed headings in an example: `## Vulnerable`, `## Secure`, `## Why`, `## Fix` — all four are required, each once, in that order.

## Add a new language

Create `content/languages/<id>.md` containing only front matter (the file name must match `id`), then add `<id>.md` examples to the lesson folders. The build warns about every lesson that has no example yet.

The site picks the new language up from the content automatically (picker, tabs, progress table, About page). Three places outside `content/` name the languages by hand; the build warns when one is missing:

- a keyword list in `KW` in `assets/js/highlight.js`, for syntax highlighting (if its line comments start with `#` instead of `//`, also add it to `hashComment` there, which the build doesn't check);
- the `**Languages:**` line in `README.md`;
- `<meta name="description">` in `index.html`.

Also add the language's comment and string syntax to `SKIP` in `scripts/lib/syntax.mjs`, so the brackets in its examples are checked; the self-test fails until you do.

```markdown
---
id: go
name: Go
ext: go
order: 6
frameworks: net/http, database/sql
memoryNote: Shown on "limited" examples — explain how memory bugs do/don't apply.
---
```

Front matter fields (all on one line each):

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | URL segment and highlighter key, e.g. `python`: lowercase letters, digits and dashes |
| `name` | yes | Display name (plain text); unique |
| `ext` | no | File extension (defaults to `id`); included in the data, not currently displayed |
| `order` | no | Position in the language picker (number, default 99); unique when given |
| `frameworks` | no | Frameworks the examples use; included in the data, not currently displayed |
| `memoryNote` | no | Shown on examples marked `applicability: limited`; required once the language has such an example |

## Add a new weakness

Run `node scripts/new-lesson.mjs <id> <slug>`, or create a folder `content/lessons/cwe-<id>-<slug>/` (lowercase, e.g. `cwe-89-sql-injection`) by hand with a `lesson.md` that starts with a Sources comment and `# CWE-<id>`, then add an example for every language (see "Add a code example").

```markdown
<!--
  Sources:
  https://cwe.mitre.org/data/definitions/89.html
  https://... (one line per incident, CVE, library version or document the lesson relies on)
-->
# CWE-89
order: 2
name: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')
short: SQL Injection
category: Injection
playground: sqli

## Summary
...

## Impact
...

## Prevention
- ...

## Quiz
Q: ...
```

Start `lesson.md` with a `<!-- Sources: ... -->` comment that lists where the lesson's facts come from: the CWE entry, and a URL (or a precise reference such as a library version and file) for every incident, CVE and technical claim, so whoever edits the lesson next can re-check them. When the comment is mainly about the incident in *Impact*, it may open with `Sources for the incident in Impact (<incident>):` instead. The site never shows it. Every lesson has one; the build warns about a `lesson.md` that doesn't start with such a comment, or whose comment doesn't list the lesson's own CWE entry (`https://cwe.mitre.org/data/definitions/<id>.html`).

Metadata lines directly under the heading:

| Field | Required | Meaning |
|---|---|---|
| `order` | yes | Position of the lesson in the course: a positive whole number; unique |
| `name` | yes | Official CWE name |
| `short` | yes | Short title used on cards and tabs; unique across lessons (so is `name`) |
| `category` | yes | Groups cards in the filter. Must be a category from `content/categories.md` (see "Categories"); the build rejects any other value |
| `playground` | no | Payload lab id: `sqli`, `xss`, `path`, `cmd` or `ssrf` (see `window.SCAPlaygrounds` in `assets/js/playgrounds.js`) |

Then the sections `## Summary`, `## Impact`, `## Prevention` (a flat `- ` bullet list, one line per bullet) and `## Quiz`, all required, each once, in that order.

The build rejects unknown field names and headings, and a field or heading given twice, so a typo or a copy-paste can't silently drop content.

Quiz format:

```markdown
Q: Question text?
- [ ] wrong answer
- [x] right answer
> Explanation shown after answering.
```

Each question needs at least two options, all different, and exactly one `[x]`; a lesson can't ask the same question twice. The explanation comes after the options. Every non-blank line in the quiz must start with `Q:`, `- [ ] `, `- [x] ` or `>`; the build rejects anything else (such as `-[ ]` or `* [ ]`) and warns about a question without an explanation, and about a quiz of three or more questions whose correct answer is always in the same position.

## Categories

`content/categories.md` lists every category as a `## <name>` heading, followed by the hint shown when a learner presses *Hint* in *Spot the bug*:

```markdown
## Injection
Follow the user input. Where does it get glued into something another interpreter parses (HTML, SQL, a shell, code)?
```

Hints are plain text (Markdown would be shown literally, so the build rejects it). To add a category, add a heading and hint here, then use the exact name in `category:`. The build fails on a lesson whose category isn't listed and warns about a listed category no lesson uses. The order of the filter chips on the home page follows the lesson `order`, not this file.

## Change the site's code

The site itself is four plain scripts with no modules, bundler or dependencies. `index.html` loads them in this order, and each one sets a global that the later ones read, so keep the order:

1. `assets/data/content.js` (generated) sets `window.SCA_CONTENT`: `{ generated, cwes, categories, languages }`, where each language's `examples` maps a CWE id to its example.
2. `assets/js/highlight.js` sets `window.SCAHighlight`: `highlight(code, langId)` (one HTML string per line) and `escapeHtml(text)`.
3. `assets/js/playgrounds.js` sets `window.SCAPlaygrounds`: one payload lab per id (see "Add a payload lab").
4. `assets/js/app.js` reads the three globals and renders the page for the current hash into `<main id="app">`: `#/` (lessons), `#/progress`, `#/about` and `#/cwe/<id>/<lang>` (`#/cwe/<id>` uses the learner's chosen language). Progress and the chosen language are kept in `localStorage` under keys starting with `sca.v1.`; renaming them would reset every learner's progress.

Styles are in `assets/css/styles.css`. After changing any of these, preview the site and run `node scripts/smoke.mjs`. Run `npm test` as well: the build and the self-test read the lab ids, the highlighter languages and the text renderer (`inline()` in `assets/js/app.js`) from these scripts.

### Add a payload lab

A lab is an object in `assets/js/playgrounds.js` that simulates how the vulnerable and the secure code would treat what the learner types. It never executes the input. `setupLab()` in `assets/js/app.js` uses these properties:

- `title`: the heading (plain text).
- `intro`: one sentence under the heading. It is inserted as HTML, so it may use tags such as `<code>`, but it must never contain input.
- `label`: the name of the input field (plain text).
- `presets`: example inputs shown as buttons, harmless ones first. The second one (or the first, if there is only one) fills the field when the page opens.
- `run(input)`: called on every keystroke and preset click. It returns `{ vulnerable, secure, vulnerableVerdict, secureVerdict }`. `vulnerable` and `secure` are HTML for the two panes, so pass the input through `esc()` before putting it in them. `vulnerableVerdict` is `{ bad, text }`, where `bad: true` shows the verdict as an attack that works. `secureVerdict` is `{ text }` and is always shown as safe. Both texts are plain text.

Register the lab under a short id in the `window.SCAPlaygrounds = { ... }` line at the end of the file. Keep that line as it is (on one line, `id: object` or a bare name), because the build and the self-test read the ids from it. Then add the id to the `playground` row in "Add a new weakness" (the self-test checks that the list there matches) and set `playground: <id>` in the lesson's `lesson.md`. The build warns about a lab that no lesson uses, and `node scripts/smoke.mjs` clicks every preset of every lab and fails if one throws or leaves a pane or verdict empty.

## Change the tooling

Everything is in `scripts/` and runs on Node alone (only `scripts/smoke.mjs` needs Playwright). `package.json` has no dependencies, only short names for the commands.

| File | What it holds |
|---|---|
| `scripts/lib/content.mjs` | The validation rules this file describes: reads `content/` and returns the site's data with every error and warning |
| `scripts/lib/syntax.mjs` | The syntax check for code examples |
| `scripts/lib/project.mjs` | What the scripts share: repository paths, the allowed fields and sections (`CWE_META`, `EXAMPLE_SECTIONS`, …), and what is read from other files: payload lab ids, highlighter languages, the site's text renderer `inline()` and the pinned Playwright version |
| `scripts/lib/server.mjs` | The static server used by `scripts/serve.mjs` and `scripts/smoke.mjs` |
| `scripts/build.mjs` | The build command: reports the problems found, warns when `README.md` or `index.html` no longer match the content, writes `assets/data/content.js` |
| `scripts/new-lesson.mjs` | The templates for new lessons and examples |
| `scripts/test-tooling.mjs` | The self-test for all of the above |

After changing any of these, run `npm test`. The self-test works on temporary copies of the repository, needs nothing installed, and also fails when this file or `README.md` no longer matches the code (fields, sections, lab ids, highlighter languages, repository paths, section links, the README's file list, Playwright version). Common changes:

- **New field or section:** add it to the list in `scripts/lib/project.mjs`, use it in `scripts/lib/content.mjs`, and document it here.
- **New validation rule:** add it to `scripts/lib/content.mjs` and a case for it to `scripts/test-tooling.mjs`: an error that one file edit triggers goes in `BROKEN`, one that needs a new, renamed or deleted file (or several edits) in `SCENARIOS`, and a warning in `WARNINGS`.
- **New command in CI's check job** (`.github/workflows/check.yml`): add it to the `test` script in `package.json` too; the two must match.
- **Playwright upgrade:** change the version in `.github/workflows/check.yml`, the install commands in `README.md` and this file, and the comment in `scripts/smoke.mjs`.

## Quality bar

The build can't check these. For code examples:

- Realistic code a developer would actually write, using common frameworks.
- One weakness per snippet; keep them short (≈ 5–25 lines).
- The secure version must be correct and idiomatic — prefer framework features over hand-rolled fixes.

For the text in `lesson.md` (the more recent lessons follow this; some older ones don't yet):

- **Summary:** a few short paragraphs, not one block. Start in plain language, with an everyday analogy if one fits, then walk through one concrete attack step by step.
- **Impact:** what an attacker gains, and preferably one real incident told briefly, with its source in the Sources comment.
- **Quiz:** three to six questions with four options each. Take the wrong answers from things developers really believe, say in the explanation why they are wrong, and vary the position of the correct one.
