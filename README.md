# Secure Coding Academy

Interactive lessons that teach developers to **spot and fix** the [2025 CWE Top 25 Most Dangerous Software Weaknesses](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html) in the language they actually write.

**Languages:** Python · JavaScript · Java · C# · C/C++  
**Weaknesses:** all 25 entries of the 2025 CWE Top 25, plus extra lessons just outside it (Hard-coded Credentials) → 130 interactive exercises

## Features

- **Spot the bug** — tap the vulnerable line(s) in a realistic snippet, get feedback and hints.
- **Side-by-side fix** — vulnerable vs. secure code with the important lines highlighted and explained.
- **Payload labs** — try real attack payloads against a *simulation* of both versions (SQL injection, XSS, path traversal, command injection, SSRF). Nothing is executed.
- **Quizzes** for every weakness, plus a progress map across all languages (stored in the browser).
- **Honest coverage of memory bugs in memory-safe languages** — shows where they still bite (unsafe/native code, pooled buffers, WebAssembly memory, DoS forms).
- Dark/light theme, mobile-friendly, keyboard accessible, zero dependencies, no build step needed to view.

## Publish on GitHub Pages

1. Push this folder to a GitHub repository.
2. In the repo: **Settings → Pages → Build and deployment → Source: GitHub Actions**.
3. The workflow in `.github/workflows/pages.yml` rebuilds the content and deploys on every push to `main`.

(Alternatively choose *Deploy from a branch* — the generated `assets/data/content.js` is committed, so the site works as-is.)

## Run locally

Just open `index.html` in a browser. Or serve it:

```bash
python3 -m http.server 8000
```

## Project layout

```
index.html                  page shell
assets/css/styles.css       styles
assets/js/app.js            routing, exercises, quizzes, progress
assets/js/highlight.js      tiny syntax highlighter
assets/js/playgrounds.js    payload labs (simulations)
assets/data/content.js      GENERATED from /content — don't edit by hand
content/cwes.md             weakness descriptions, prevention, quizzes
content/examples/<lang>.md  one file per language, one section per CWE
scripts/build.mjs           content → assets/data/content.js (validates too)
```

## Adding content

See [CONTRIBUTING.md](CONTRIBUTING.md). In short: write Markdown, run `node scripts/build.mjs`, commit.

## Disclaimer

Snippets are deliberately short and focus on one weakness each; the secure versions show the key fix, not a fully hardened application. Never deploy the vulnerable examples. CWE™ is a trademark of The MITRE Corporation.
