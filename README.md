# Secure Coding Academy

Interactive lessons that teach developers a wide variety of application security concepts by having them **spot and fix** real vulnerable code in the language they actually write.

**Languages:** Python · JavaScript · Java · C# · C/C++ · Go · PHP (Injection and the newest lessons so far)  
**Topics:** injection (including LLM prompt injection, NoSQL injection, LDAP injection, XPath injection, server-side template injection, log injection and CSV formula injection), cross-site scripting, access control, security checks that fail open, authentication and session fixation, request forgery, cross-origin (CORS) policies, cross-site WebSocket hijacking, DNS rebinding against local servers, open redirects, password reset poisoning, brute-force guessing of passwords and one-time codes, unsafe file and data handling (including XML external entities and symlink following), mass assignment, token verification, TLS certificate validation, password hashing, secure randomness, timing-safe secret comparison, AES-GCM nonce reuse, replay attacks on signed webhooks, unverified updates and downloads, race conditions, integer overflow, memory safety, resource exhaustion (including regex denial of service and decompression bombs), private data in shared caches (including web cache deception) and secrets management: 57 lessons, 356 interactive exercises

## Features

- **Spot the bug** — tap the vulnerable line(s) in a realistic snippet, get feedback and hints.
- **Side-by-side fix** — vulnerable vs. secure code with the important lines highlighted and explained.
- **Payload labs** — try real attack payloads against a *simulation* of both versions (SQL injection, XSS, path traversal, command injection, SSRF). Nothing is executed.
- **Quizzes** for every weakness, plus a progress map across all languages (stored in the browser).
- **Honest coverage of memory bugs in memory-safe languages** — shows where they still bite (unsafe/native code, pooled buffers, WebAssembly memory, DoS forms).
- Dark/light theme, mobile-friendly, keyboard accessible, zero dependencies, no build step needed to view.

## How the site is built and deployed

The site is static: `index.html` loads plain scripts from `assets/`, routing is hash-based (`#/cwe/89/python`), and there are no runtime dependencies. The only build step turns the lesson Markdown in `content/` into one data file:

```bash
node scripts/build.mjs           # validate content/ and regenerate assets/data/content.js
node scripts/build.mjs --check   # validate only; fails if content.js is stale or hand-edited
node scripts/build.mjs --verbose # either mode: list every missing example file, not one line per language
```

Any current Node.js works (CI uses Node 22); there is nothing to install, not even with `npm install`. `package.json` only gives the commands short names:

| Shortcut | Runs |
|---|---|
| `npm run build` | the build |
| `npm run check` | the build with `--check` |
| `npm test` | the content check and the tooling self-test below, exactly what CI's check job runs |
| `npm start` | the local preview server |
| `npm run smoke` | the render smoke test below (needs Playwright) |
| `npm run new-lesson -- <args>` | the lesson template script |

The build **fails** with a file name and a reason when content is malformed, such as a missing or misspelled field, a wrong `>>>`/`+++` marker, a broken quiz line or Markdown the site can't show, or a JavaScript example that doesn't parse ([CONTRIBUTING.md](CONTRIBUTING.md) has the rules). It **warns** about gaps, such as missing examples, unbalanced brackets in an example or a README/`index.html` language list or lesson total that no longer matches the content. Rebuilding unchanged content leaves `content.js` byte-for-byte identical; its `generated` date only moves when the content does.

If you change the tooling itself (anything in `scripts/`, or `package.json`), also run its self-test. It needs nothing installed, works on temporary copies of the repository, and checks that malformed content is still rejected, that the scripts still work, and that the docs still match the code (see "Change the tooling" in [CONTRIBUTING.md](CONTRIBUTING.md)):

```bash
node scripts/test-tooling.mjs
```

A render smoke test opens every page and every lesson in a headless browser, solves each exercise and quiz, and fails on page errors, lessons that don't render, or broken exercises, quizzes, payload labs, filters, language switching and other navigation. It is the only part that needs a dependency (Playwright); CI runs it on every push and pull request, and you can run it locally. The Playwright version is pinned in `.github/workflows/check.yml`; install the same one (the smoke test warns if yours differs, and the tooling self-test fails if these docs name another version):

```bash
npm install --no-save --no-package-lock playwright@1.63.0 && npx playwright install chromium   # once
node scripts/smoke.mjs
```

**Generated vs. hand-written:** `assets/data/content.js` is the only generated file. It is committed (so the site also works when served straight from the branch), but never edit it by hand: change `content/` and rebuild. `.gitattributes` marks it as generated, so GitHub collapses its diff in pull requests (review the Markdown in `content/` instead), and keeps every text file at LF line endings on every OS, so a Windows checkout doesn't make `--check` report a stale file.

**Deployment** (GitHub Pages). Every push to `master` is currently published twice, with the same files:

- `.github/workflows/pages.yml` ("Deploy to GitHub Pages") runs the build and deploys the repository root on every push to `master` (or `main`).
- GitHub's built-in "pages build and deployment" run, which is not a file in this repository, publishes the branch as committed, **without running the build**. GitHub starts it while *Settings → Pages → Source* is *Deploy from a branch*. Switching that setting to *GitHub Actions* leaves only the workflow above, which refuses to publish malformed content. Until then, a stale committed `content.js` can reach the site, so always commit the rebuilt file.
- `.github/workflows/check.yml` runs `node scripts/build.mjs --check`, the tooling self-test (`scripts/test-tooling.mjs`) and the render smoke test (`scripts/smoke.mjs`, Playwright pinned to one version) on every push and pull request. Neither job gates the deployment.
- `.nojekyll` stops GitHub Pages from running Jekyll over the files.

## Run locally

Open `index.html` in a browser, or serve the folder and open <http://localhost:8000>:

```bash
node scripts/serve.mjs           # or: npm start, or python3 -m http.server 8000
```

`scripts/serve.mjs` needs only Node, takes an optional port (`node scripts/serve.mjs 3000`) and serves what is on disk, so rebuild after editing `content/` and reload. It uses the same server (`scripts/lib/server.mjs`) as the smoke test.

## Project layout

```
index.html                       page shell (loads the scripts below in order)
assets/css/styles.css            styles
assets/js/app.js                 routing, exercises, quizzes, progress
assets/js/highlight.js           tiny syntax highlighter (keyword list per language id)
assets/js/playgrounds.js         payload labs (simulations), registered in window.SCAPlaygrounds
assets/data/content.js           GENERATED from content/ — don't edit by hand
content/languages/<lang>.md      one file per language: front matter only (name, order, notes)
content/categories.md            the lesson categories and the "Hint" text for each
content/lessons/cwe-<id>-<slug>/ one folder per weakness, e.g. cwe-89-sql-injection/
  lesson.md                      sources comment, metadata, summary, impact, prevention, quiz
  <lang>.md                      the code example for one language (python.md, java.md, …)
scripts/build.mjs                content/ → assets/data/content.js: reports problems, checks README/index.html, writes the file
scripts/new-lesson.mjs           creates template files for a new lesson or code example
scripts/serve.mjs                local preview server (Node only), see "Run locally"
scripts/test-tooling.mjs         self-test for the build, the validator and new-lesson.mjs (no dependencies)
scripts/smoke.mjs                headless-browser check that every page renders and navigation works (needs Playwright)
scripts/lib/content.mjs          the content format: reads and validates content/ (every rule in CONTRIBUTING.md)
scripts/lib/syntax.mjs           syntax check for the code examples (JavaScript parsed, brackets compared in the rest)
scripts/lib/project.mjs          shared by the scripts: paths, the allowed fields and sections, names read from assets/js/ and CI
scripts/lib/server.mjs           static file server for the repository root, shared by serve.mjs and smoke.mjs
package.json                     no dependencies: npm shortcuts (npm test, npm start, ...) for the node commands above
.github/workflows/pages.yml      build + deploy to GitHub Pages
.github/workflows/check.yml      content validation, tooling self-test and render smoke test for pushes and pull requests
.gitattributes                   LF line endings everywhere; marks content.js as generated
.editorconfig                    editor settings for the whitespace rules the build enforces
```

## Adding content

See [CONTRIBUTING.md](CONTRIBUTING.md). In short: everything about one weakness lives in its folder under `content/lessons/` (`node scripts/new-lesson.mjs <cwe-id> <slug>` creates one from a template); edit the Markdown there, run `node scripts/build.mjs`, preview locally, and commit both the Markdown and the regenerated `assets/data/content.js`. How the scripts in `assets/` fit together, and how to add a payload lab, is in the "Change the site's code" section there.

## Disclaimer

Snippets are deliberately short and focus on one weakness each; the secure versions show the key fix, not a fully hardened application. Never deploy the vulnerable examples. CWE™ is a trademark of The MITRE Corporation.
