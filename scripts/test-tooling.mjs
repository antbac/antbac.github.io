#!/usr/bin/env node
// Self-test for the content tooling (scripts/build.mjs, the validator it runs, scripts/lib/content.mjs,
// scripts/new-lesson.mjs and the preview server scripts/serve.mjs). No dependencies:
//
//   node scripts/test-tooling.mjs
//
// The build's validation is what stops a malformed lesson from reaching the site, but a change to
// the validator could quietly switch a check off. This copies the repository's content and scripts into
// a temporary folder and, on such copies only, checks that:
//   - the current content passes `--check`, and rebuilding it leaves content.js unchanged;
//   - each kind of broken content (a missing or misplaced marker, a misspelled field or heading,
//     a bad quiz line, an unknown category, trailing whitespace, the wrong indentation, a misnamed
//     folder or language file, a broken categories.md, ...) fails the build with its error message
//     and leaves content.js untouched (BROKEN and SCENARIOS: one case per error the validator reports);
//   - each kind of gap (a missing example, a quiz question without an explanation, an unused
//     category or payload lab, ...) produces its warning without failing the build (WARNINGS);
//   - the README totals and language-list drift warnings still fire;
//   - new-lesson.mjs creates a template the build rejects until it is filled in, and never
//     overwrites a file;
//   - content.js and lessons checked out with CRLF line endings still pass `--check`;
//   - inline() in assets/js/app.js renders the supported Markdown, and leaves `code` alone;
//   - highlight() in assets/js/highlight.js shows the code of every example unaltered;
//   - CONTRIBUTING.md documents exactly the fields, sections, payload lab ids and highlighter
//     languages that build.mjs accepts (defined in scripts/lib/project.mjs) and assets/js/ defines;
//   - the syntax check for examples covers every language and accepts valid code;
//   - links to sections in the docs work, and README.md's "Project layout" lists every script;
//   - every repository path that README.md and CONTRIBUTING.md mention exists, and their
//     Playwright install commands name the version CI pins;
//   - the package.json shortcuts name existing scripts, and `npm test` runs what CI's check job runs;
//   - serve.mjs (and scripts/lib/server.mjs, shared with smoke.mjs) serves the site and nothing
//     outside the repository.
// Nothing in the repository is modified. Run it after changing build.mjs, new-lesson.mjs, serve.mjs,
// package.json or anything in scripts/lib/;
// CI runs it on every push and pull request (.github/workflows/check.yml).

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { execFile, spawnSync } from "node:child_process";
import * as project from "./lib/project.mjs";
import { syntaxProblem } from "./lib/syntax.mjs";

const { ROOT } = project;
const TMP_BASE = fs.mkdtempSync(path.join(os.tmpdir(), "sca-tooling-"));
process.on("exit", () => fs.rmSync(TMP_BASE, { recursive: true, force: true })); // also when a check throws
// A copy of everything build.mjs and new-lesson.mjs read or write.
const makeCopy = (name) => {
  const dir = path.join(TMP_BASE, name);
  for (const p of ["scripts", "content", "assets", "README.md", "index.html"]) {
    fs.cpSync(path.join(ROOT, p), path.join(dir, p), { recursive: true });
  }
  return dir;
};
const TMP = makeCopy("main");

const failures = [];
let passed = 0;
const check = (name, ok, detail = "") => {
  if (ok) passed++;
  else failures.push(`${name}${detail ? `\n    ${detail.trim().split("\n").join("\n    ")}` : ""}`);
};

const run = (script, ...args) => {
  const r = spawnSync(process.execPath, [path.join(TMP, "scripts", script), ...args], { encoding: "utf8" });
  return { code: r.status, out: (r.stdout || "") + (r.stderr || "") };
};
const tmp = (rel) => path.join(TMP, rel);
const readTmp = (rel) => fs.readFileSync(tmp(rel), "utf8");
const OUT = "assets/data/content.js";

// ---------- The current content is valid ----------
{
  const r = run("build.mjs", "--check");
  check("current content passes build.mjs --check", r.code === 0, r.out);
  const r2 = run("build.mjs");
  check("rebuilding unchanged content leaves content.js unchanged", r2.code === 0 && /^Unchanged /m.test(r2.out), r2.out);
  // scripts/lib/content.mjs can be used on its own (by build.mjs or any other script): it returns
  // exactly the data in content.js, and calling it twice gives the same result (no leftover state).
  const { loadContent } = await import(new URL(`file://${tmp("scripts/lib/content.mjs")}`).href);
  const a = loadContent();
  const b = loadContent();
  const data = JSON.parse(readTmp(OUT).replace(/^[^\n]*\nwindow\.SCA_CONTENT = /, "").replace(/;\n$/, ""));
  const same = JSON.stringify({ cwes: a.cwes, categories: a.categories, languages: a.languages })
    === JSON.stringify({ cwes: data.cwes, categories: data.categories, languages: data.languages });
  check("loadContent() in scripts/lib/content.mjs returns the data in content.js, with no errors", same && !a.errors.length, a.errors.join("\n"));
  check("loadContent() gives the same result when called twice", JSON.stringify(a) === JSON.stringify(b));
}

// ---------- Broken content fails the build ----------
const L = "content/lessons/cwe-89-sql-injection"; // has a playground, markers on several lines, a quiz
const LIMITED = "content/lessons/cwe-122-heap-based-buffer-overflow/python.md"; // applicability: limited

// Replace the first occurrence of `from` (string or RegExp) and fail loudly if the fixture changed.
const sub = (from, to) => (text) => {
  const next = text.replace(from, to);
  if (next === text) throw new Error(`fixture no longer contains ${from}; update scripts/test-tooling.mjs`);
  return next;
};

const BROKEN = [
  ["no >>> marker in Vulnerable", `${L}/python.md`, (t) => sub(/^>>> /gm, "    ")(t), "no vulnerable line marked"],
  ["marker without a space", `${L}/python.md`, sub(/^>>> +/m, ">>>"), "marker needs a space after it"],
  ["+++ marker in Vulnerable", `${L}/python.md`, sub(/^>>> /m, "+++ "), `"+++ " is not used in this block`],
  ["code block tagged with another language", `${L}/python.md`, sub("```python\n", "```py\n"), "the code block must open with ```python"],
  ["marker on an empty line", `${L}/python.md`, sub(/^>>> /m, ">>> \n>>> "), "marks an empty line"],
  ["extra text next to a code block", `${L}/python.md`, sub("## Secure\n", "## Secure\nstray text\n"), "only one code block is allowed"],
  ["missing ## Why", `${L}/python.md`, sub("## Why", "## Fix"), `missing "## Why"`],
  ["heading for another CWE", `${L}/python.md`, sub("# CWE-89", "# CWE-90"), "but the folder is for CWE-89"],
  ["heading above the lesson's own", `${L}/lesson.md`, sub("# CWE-89", "## Notes\n# CWE-89"), `text outside a "# CWE-" section: ## Notes`],
  ["JavaScript example with a syntax error", `${L}/javascript.md`, sub(/(## Secure\n```javascript\n)/, "$1if (\n"), "not valid JavaScript, line "],
  ["unknown applicability", LIMITED, sub("applicability: limited", "applicability: limit"), "applicability must be one of"],
  ["misspelled lesson field", `${L}/lesson.md`, sub("short:", "shrot:"), `unknown field "shrot"`],
  ["misspelled section heading", `${L}/lesson.md`, sub("## Impact", "## Impacts"), `unknown section "## impacts"`],
  ["missing required field", `${L}/lesson.md`, sub(/^name:.*\n/m, ""), `missing "name"`],
  ["category not in categories.md", `${L}/lesson.md`, sub("category: Injection", "category: Injections"), "unknown category"],
  ["unknown playground", `${L}/lesson.md`, sub("playground: sqli", "playground: sql"), "unknown playground"],
  ["non-integer order", `${L}/lesson.md`, sub(/^order: .*$/m, "order: 2.5"), `"order" must be a positive whole number`],
  ["order new-lesson.mjs can't read", `${L}/lesson.md`, sub(/^order: .*$/m, "order: 0x40"), `"order" must be a positive whole number`],
  ["duplicate order", `${L}/lesson.md`, sub(/^order: .*$/m, "order: 1"), "share order 1"],
  ["Prevention line that isn't a bullet", `${L}/lesson.md`, sub("## Prevention\n", "## Prevention\nnot a bullet\n"), `must be a "- " bullet`],
  ["nested Prevention bullet", `${L}/lesson.md`, sub(/(## Prevention\n- .*\n)/, "$1  - a detail\n"), "nested bullets are not supported"],
  ["malformed quiz option", `${L}/lesson.md`, sub("- [ ] ", "-[ ] "), "quiz: unrecognized line"],
  ["two correct quiz answers", `${L}/lesson.md`, sub("- [ ] ", "- [x] "), "more than one answer"],
  ["duplicate quiz option", `${L}/lesson.md`, sub(/^(- \[ \] .*)$/m, "$1\n$1"), "lists the option"],
  ["duplicate quiz question", `${L}/lesson.md`, (t) => { const q = t.match(/^Q:.*$/m)[0]; return t + `\n${q}\n- [ ] a\n- [x] b\n`; }, "quiz asks"],
  ["Secure code identical to Vulnerable", `${L}/python.md`, (t) => { const v = t.match(/## Vulnerable\n(```[\s\S]*?\n```)/)[1].replace(/^>>> /gm, "+++ "); return sub(/(## Secure\n)```[\s\S]*?\n```/, (_, h) => h + v)(t); }, "contain the same code"],
  ["two lessons with the same short title", `${L}/lesson.md`, sub(/^short: .*$/m, "short: Cross-site Scripting (XSS)"), `has the same "short"`],
  ["quiz question with one option", `${L}/lesson.md`, sub(/^Q:/m, "Q: Lonely?\n- [x] only\n\nQ:"), "needs at least 2 options"],
  ["quiz question without text", `${L}/lesson.md`, sub(/^Q:.*$/m, "Q:"), `has no text after "Q:"`],
  ["quiz option after the explanation", `${L}/lesson.md`, sub(/^(>.*)$/m, "$1\n- [ ] a late option"), `option after the "> " explanation`],
  ["Markdown in a lesson title", `${L}/lesson.md`, sub(/^short: .*$/m, "short: `SQL` Injection"), `"short" is shown as plain text`],
  ["unbalanced inline code", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nAn `unclosed span.\n\n"), "unbalanced `"],
  ["unbalanced bold", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nA **bold start.\n\n"), "unbalanced **"],
  ["relative link", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nSee [docs](/docs).\n\n"), "links must be absolute"],
  ["unclosed code fence", `${L}/java.md`, (t) => t + "\n```\n", "unclosed ``` code fence"],
  ["Markdown in a category hint", "content/categories.md", sub("## Injection\n", "## Injection\nUse `this`.\n"), "shown as plain text"],
  ["list in a text section", `${L}/lesson.md`, sub("## Impact\n", "## Impact\n- one\n- two\n\n"), "are not supported in text: - one"],
  ["heading inside a text section", `${L}/python.md`, sub("## Why\n", "## Why\n### Details\n\n"), "are not supported in text: ### Details"],
  ["code block in a text section", `${L}/python.md`, sub("## Why\n", "## Why\n```python\nx = 1\n```\n\n"), "are not supported in text: ```python"],
  ["bold text the renderer can't format", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nThis is **2 * 3**.\n\n"), "would show literally on the site"],
  ["HTML comment in a code block", `${L}/python.md`, sub(/^>>> /m, "<!-- note -->\n>>> "), "HTML comment inside a code block"],
  ["unclosed HTML comment", `${L}/lesson.md`, sub("## Impact\n", "## Impact\n<!-- todo\n\n"), "HTML comment is never closed"],
  ["front matter line that isn't a field", "content/languages/go.md", sub(/^frameworks:/m, "frameworks"), `front matter: expected "field: value"`],
  ["repeated section heading", `${L}/lesson.md`, sub("## Quiz\n", "## Summary\nAgain.\n\n## Quiz\n"), `"## Summary" appears more than once`],
  ["sections out of order", `${L}/python.md`, (t) => { const why = t.match(/## Why\n[\s\S]*?(?=## Fix)/)[0]; return sub(why, "")(t).trimEnd() + "\n\n" + why; }, "sections must be in the order"],
  ["repeated lesson field", `${L}/lesson.md`, sub("short:", "name: Twice\nshort:"), `field "name" is given more than once`],
  ["repeated example field", `${L}/python.md`, sub("context:", "applicability: native\ncontext:"), `field "applicability" is given more than once`],
  ["repeated language front matter field", "content/languages/go.md", sub("name: Go", "name: Go\nname: Golang"), `field "name" is given more than once`],
  ["unknown language front matter field", "content/languages/go.md", sub("name: Go", "name: Go\ncolour: blue"), `unknown front matter field "colour"`],
  ["trailing whitespace", `${L}/lesson.md`, sub(/^(short: .*)$/m, "$1 "), "ends with spaces or tabs"],
  ["trailing whitespace in a code block", `${L}/python.md`, sub(/^(>>> .*)$/m, "$1\t"), "ends with spaces or tabs"],
  ["no newline at the end of the file", `${L}/python.md`, (t) => t.trimEnd(), "must end with a newline"],
  ["blank lines at the end of the file", "content/categories.md", (t) => t + "\n\n", "ends with blank lines"],
  ["tab indentation in a space-indented language", `${L}/python.md`, sub(/^>>>     /m, ">>> \t"), "is indented with a tab; python code is indented with spaces"],
  ["space indentation in Go", `${L}/go.md`, sub(/^\t(?=\S)/m, "    "), "is indented with spaces; go code is indented with tabs"],
  ["merge conflict markers in text", `${L}/lesson.md`, sub("## Impact\n", "## Impact\n<<<<<<< HEAD\nOne.\n=======\nTwo.\n>>>>>>> topic\n\n"), "leftover merge conflict marker"],
  ["merge conflict marker in code", `${L}/python.md`, sub(/^>>> /m, "=======\n>>> "), "leftover merge conflict marker"],
  ["invisible character in code", `${L}/python.md`, sub(/^>>> /m, ">>> \u00a0"), "invisible character (U+00A0)"],
  ["byte order mark at the start of the file", `${L}/lesson.md`, (t) => "\ufeff" + t, "invisible character (U+FEFF)"],
  ["marker after the indentation", `${L}/python.md`, sub(/^>>> /m, "    >>> x = 1\n>>> "), "a marker must be at the very start of the line"],
  ["link URL with parentheses", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nSee [a](https://x.test/A_(b)).\n\n"), "as %28 and %29"],
  ["underscore emphasis", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nThis is __bold__.\n\n"), `"__bold__" would show literally`],
  ["image", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nSee ![a](https://x.test/a.png).\n\n"), "images are not supported"],
  ["space inside a link", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nSee [a] (https://x.test/).\n\n"), "a link has no space between"],
  ["HTML entity in text", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nA &lt;b&gt; tag.\n\n"), `"&lt;" would show literally`],
  ["strikethrough", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nThis is ~~old~~ new.\n\n"), `strikethrough is not supported`],
  ["backslash escape", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nNot \\*italic\\*.\n\n"), `there are no backslash escapes`],
  ["reference link", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nSee [a][1].\n\n"), `write the URL in the link itself`],
  ["bare URL", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nSee https://x.test/a for more.\n\n"), `a bare URL isn't clickable`],
  ["italics that are never closed", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nThis is *odd text.\n\n"), `a single * would show literally`],
  ["horizontal rule in a text section", `${L}/lesson.md`, sub("## Impact\n", "## Impact\n---\n\n"), `are not supported in text: ---`],
  ["soft hyphen", `${L}/lesson.md`, sub("## Impact\n", "## Impact\nAn in\u00adput.\n\n"), "invisible character (U+00AD)"],
  ["control character in code", `${L}/python.md`, sub(/^>>> /m, ">>> \u0007"), "invisible character (U+0007)"],
  ["blank line at the start of a code block", `${L}/python.md`, sub("```python\n", "```python\n\n"), "starts or ends with a blank line"],
  [">>> on a line with only a bracket", `${L}/java.md`, sub(/^>>> /m, ">>> }\n>>> "), "marks a line without code of its own"],
  [">>> on a // comment", `${L}/java.md`, sub(/^>>> /m, ">>> // look here\n>>> "), "marks a line without code of its own"],
  [">>> on a # comment", `${L}/python.md`, sub(/^>>> /m, ">>> # look here\n>>> "), "marks a line without code of its own"],
  ["two languages with the same name", "content/languages/go.md", sub("name: Go", "name: PHP"), `has the same "name" as`],
  ["two languages with the same order", "content/languages/go.md", sub(/^order: .*$/m, "order: 1"), `has the same "order" as`],
  ["Markdown in a language name", "content/languages/go.md", sub("name: Go", "name: **Go**"), `"name" is shown as plain text`],
];

const before = readTmp(OUT);

// Hidden files that an operating system or editor leaves behind are not content.
{
  const hidden = ["content/.DS_Store", "content/languages/.DS_Store", "content/lessons/.DS_Store", `${L}/.lesson.md.swp`];
  for (const rel of hidden) fs.writeFileSync(tmp(rel), "\0");
  const r = run("build.mjs", "--check");
  for (const rel of hidden) fs.rmSync(tmp(rel));
  check("build ignores hidden files such as .DS_Store", r.code === 0, r.out);
}

// Problems that take more than one edit, or a new, renamed or deleted file. Each case maps paths to
// their new content: a string (the whole file), a function of the current text (as in BROKEN), or
// null (delete the file or folder). Everything is restored afterwards.
const G = "content/lessons/cwe-89-sql-injection/go.md";
const SCENARIOS = [
  ["example file for an unknown language", { [`${L}/ruby.md`]: "# CWE-89\n" }, "unexpected file; examples are named after a language"],
  ["file directly in content/", { "content/notes.md": "# CWE-89\n" }, "unexpected file or folder; content/ holds only"],
  ["file directly in content/lessons", { "content/lessons/notes.md": "# CWE-89\n" }, "unexpected file (each lesson is a folder"],
  ["language id that can't be part of a URL", { "content/languages/C Sharp.md": "---\nid: C Sharp\nname: C Sharp\n---\n" }, "language id must be lowercase letters"],
  ["lesson folder id with a leading zero", { "content/lessons/cwe-089-again/lesson.md": "# CWE-089\n" }, "folder name must be cwe-<id>-<slug>"],
  ["lesson folder name with capitals", { "content/lessons/CWE-9999-Upper/lesson.md": "# CWE-9999\n" }, "folder name must be cwe-<id>-<slug> in lowercase"],
  ["two folders for one CWE", { "content/lessons/cwe-89-again/lesson.md": "# CWE-89\n" }, "CWE-89 already has a lesson folder"],
  ["lesson folder without lesson.md", { "content/lessons/cwe-9999-empty/python.md": "# CWE-9999\n" }, "missing lesson.md"],
  ["two # CWE- sections in one file", { [`${L}/lesson.md`]: (t) => t + "\n# CWE-89\n" }, `expected exactly one "# CWE-89" section, found 2`],
  ["text before the # CWE- heading", { [`${L}/python.md`]: (t) => "stray line\n" + t }, `text outside a "# CWE-" section`],
  ["line before the first ## heading that isn't a field", { [`${L}/lesson.md`]: sub("short:", "just some text\nshort:") }, "unexpected line before the first"],
  ["missing ## Secure", { [`${L}/python.md`]: (t) => t.replace(/## Secure\n```[\s\S]*?\n```\n\n/, "") }, `needs "## Vulnerable" and "## Secure" code blocks`],
  ["two lessons with the same name", { [`${L}/lesson.md`]: sub(/^name: .*$/m, "name: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')") }, `has the same "name"`],
  ["Markdown in an example context", { [`${L}/python.md`]: sub(/^context: .*$/m, "context: `sqlite3`") }, "context is shown as plain text"],
  ["limited example in a language without memoryNote", { "content/languages/python.md": sub(/^memoryNote:.*\n/m, "") }, `no memoryNote to show`],
  ["language file without front matter", { "content/languages/go.md": "id: go\n" }, "needs front matter with at least id and name"],
  ["language file named differently from its id", { "content/languages/go.md": null, "content/languages/golang.md": (t) => t }, `file name must match the language id ("go.md")`],
  ["language with the reserved id lesson", { "content/languages/lesson.md": "---\nid: lesson\nname: Lesson\n---\n" }, `"lesson" is reserved`],
  ["example code in a language file", { "content/languages/go.md": (t) => t + "\n# CWE-89\n" }, "only front matter belongs here"],
  ["non-numeric language order", { "content/languages/go.md": sub(/^order: .*$/m, "order: sixth") }, `"order" must be a number`],
  ["non-Markdown file in content/languages", { "content/languages/notes.txt": "notes\n" }, "unexpected file (expected <language id>.md)"],
  ["duplicate category", { "content/categories.md": (t) => t + "\n## Injection\nAgain.\n" }, `duplicate category "Injection"`],
  ["category without a hint", { "content/categories.md": (t) => t + "\n## Unused\n" }, `category "Unused" has no hint text`],
  ["text before the first category", { "content/categories.md": (t) => "stray line\n" + t }, `expected a "## <category name>" heading`],
  ["missing categories.md", { "content/categories.md": null }, "content/categories.md: missing"],
];
// Gaps the build reports as warnings: it still succeeds.
const WARNINGS = [
  ["Secure code without a +++ line", { [`${L}/python.md`]: (t) => t.replace(/^\+\+\+ /gm, "") }, `secure code has no "+++ " highlighted lines`],
  ["quiz question without an explanation", { [`${L}/lesson.md`]: (t) => t.replace(/^>.*\n/m, "") }, `has no "> " explanation`],
  ["quiz with every answer in the same position", { [`${L}/lesson.md`]: (t) => t.replace(/(?:^- \[[ x]\] .*\n)+/gm, (o) => o.replace(/^- \[x\]/gm, "- [ ]").replace("- [ ]", "- [x]")) }, "the correct answer is always option 1"],
  ["category no lesson uses", { "content/categories.md": (t) => t + "\n## Unused\nA hint.\n" }, `category "Unused" in content/categories.md is not used`],
  ["payload lab no lesson uses", { [`${L}/lesson.md`]: sub("playground: sqli\n", "") }, `payload lab "sqli" in assets/js/playgrounds.js is not used by any lesson`],
  ["example with an unclosed bracket", { [`${L}/java.md`]: sub(/(## Secure\n```java\n)/, "$1if (\n") }, `CWE-89 Secure: line 1: "(" is never closed`],
  ["missing example", { [G]: null }, "go: no example yet for"],
  ["language without a highlighter keyword list", { "content/languages/rust.md": "---\nid: rust\nname: Rust\n---\n" }, "rust: no keyword list in assets/js/highlight.js"],
  ["lesson without a Sources comment", { [`${L}/lesson.md`]: (t) => t.replace(/^<!--[\s\S]*?-->\n/, "") }, `no "<!-- Sources: ... -->" comment at the top`],
  ["Sources comment without a URL", { [`${L}/lesson.md`]: (t) => t.replace(/^(<!--[\s\S]*?-->)/, (c) => c.replace(/https?:\/\//g, "")) }, "the Sources comment lists no http(s) URL"],
  ["Sources comment without the lesson's own CWE entry", { [`${L}/lesson.md`]: sub("definitions/89.html", "definitions/943.html") }, "the Sources comment doesn't list the lesson's own CWE entry"],
  ["index.html description missing a language", { "index.html": sub(" and PHP.", ".") }, "index.html meta description does not mention PHP"],
];

const applyFiles = (dir, files) => {
  const saved = new Map();
  for (const rel of Object.keys(files)) {
    const p = path.join(dir, rel);
    saved.set(rel, fs.existsSync(p) ? fs.readFileSync(p, "utf8") : undefined);
  }
  for (const [rel, change] of Object.entries(files)) {
    // A function of the current text; for a new path it gets the text of the first deleted file
    // (so { old: null, new: (t) => t } renames a file).
    const source = saved.get(rel) ?? [...saved.entries()].find(([r]) => files[r] === null)?.[1];
    const next = typeof change === "function" ? change(source) : change;
    if (next === null) fs.rmSync(path.join(dir, rel), { force: true });
    else { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), next); }
  }
  return () => {
    for (const [rel, text] of saved) {
      if (text === undefined) {
        fs.rmSync(path.join(dir, rel), { force: true });
        // Remove a folder created for the case, such as a new lesson folder, once it is empty.
        const folder = path.dirname(path.join(dir, rel));
        if (fs.existsSync(folder) && !fs.readdirSync(folder).length) fs.rmdirSync(folder);
      } else fs.writeFileSync(path.join(dir, rel), text);
    }
  };
};

// Each case is one build of an edited copy. There are over a hundred, so several run at the same time,
// each worker on a copy of its own; results are reported in the order of the lists above.
const CASES = [
  ...BROKEN.map(([name, rel, edit, expected]) => ({ name, files: { [rel]: edit }, expected, fails: true })),
  ...SCENARIOS.map(([name, files, expected]) => ({ name, files, expected, fails: true })),
  ...WARNINGS.map(([name, files, expected]) => ({ name, files, expected, fails: false })),
];
const buildIn = (dir, ...args) => new Promise((resolve) => {
  execFile(process.execPath, [path.join(dir, "scripts/build.mjs"), ...args], { maxBuffer: 1 << 26 }, (e, stdout, stderr) => {
    resolve({ code: e ? e.code : 0, out: stdout + stderr });
  });
});
const results = new Array(CASES.length);
let nextCase = 0;
await Promise.all(Array.from({ length: Math.min(4, os.cpus().length || 1) }, async (_, worker) => {
  const dir = makeCopy(`worker-${worker}`);
  const out = path.join(dir, OUT);
  while (nextCase < CASES.length) {
    const i = nextCase++;
    const restore = applyFiles(dir, CASES[i].files);
    const r = await buildIn(dir);
    restore();
    results[i] = { ...r, untouched: fs.readFileSync(out, "utf8") === before };
    fs.writeFileSync(out, before); // a successful build rewrites it; and one failure mustn't affect the next case
  }
  const r = await buildIn(dir, "--check");
  check(`temporary copy ${worker} is back to the original content after its cases`, r.code === 0, r.out);
}));
CASES.forEach(({ name, expected, fails }, i) => {
  const { code, out, untouched } = results[i];
  if (fails) {
    check(`build fails on: ${name}`, code === 1 && out.includes(expected), `expected exit 1 with "${expected}", got exit ${code}:\n${out}`);
    check(`content.js left alone on: ${name}`, untouched);
  } else {
    const warned = out.split("\n").some((l) => l.startsWith("warning:") && l.includes(expected));
    check(`build warns on: ${name}`, code === 0 && warned, `expected exit 0 with a warning "${expected}", got exit ${code}:\n${out}`);
  }
});

// A hand-edited content.js is caught by --check.
{
  fs.writeFileSync(tmp(OUT), before + "// edited by hand\n");
  const r = run("build.mjs", "--check");
  fs.writeFileSync(tmp(OUT), before);
  check("--check fails on a hand-edited content.js", r.code === 1 && r.out.includes("is out of date"), r.out);
}

// A mistyped option must not fall through to a build that writes content.js.
{
  fs.writeFileSync(tmp(OUT), before + "// stale\n");
  const r = run("build.mjs", "--chekc");
  check("build.mjs rejects an unknown argument and writes nothing", r.code === 2 && r.out.includes("unknown argument --chekc") && readTmp(OUT) === before + "// stale\n", r.out);
  fs.writeFileSync(tmp(OUT), before);
}

// Text that looks like the unsupported Markdown above but is fine.
{
  const original = readTmp(`${L}/lesson.md`);
  fs.writeFileSync(tmp(`${L}/lesson.md`), sub("## Impact\n", "## Impact\nA snake_case_name, 2 * 3, `~~x~~`, `https://x.test/`, [https://x.test](https://x.test), `C:\\*`, `__init__`, `&lt;`, R&D; [a](https://x.test/_b_?c=1&lt=2) and [b](https://x.test/A_%28b%29).\n\n")(original));
  const r = run("build.mjs");
  fs.writeFileSync(tmp(`${L}/lesson.md`), original);
  fs.writeFileSync(tmp(OUT), before);
  check("build accepts underscores, entities and brackets where they are harmless", r.code === 0, r.out);
}

// Marked lines that start like a comment but are code.
{
  const edits = { [`${L}/java.md`]: "/* note */ f();", [`${L}/php.md`]: "#[Route('/x')]", "content/lessons/cwe-120-classic-buffer-overflow/cpp.md": "#define N 8" };
  const restore = applyFiles(TMP, Object.fromEntries(Object.entries(edits).map(([rel, line]) => [rel, sub(/^>>> /m, `>>> ${line}\n>>> `)])));
  const r = run("build.mjs");
  restore();
  fs.writeFileSync(tmp(OUT), before);
  check("build accepts >>> on attributes, directives and code after a comment", r.code === 0, r.out);
}

// CRLF line endings (a Windows checkout with core.autocrlf) are not mistaken for changes.
{
  const lesson = readTmp(`${L}/python.md`);
  fs.writeFileSync(tmp(OUT), before.replace(/\n/g, "\r\n"));
  fs.writeFileSync(tmp(`${L}/python.md`), lesson.replace(/\n/g, "\r\n"));
  const r = run("build.mjs", "--check");
  check("--check accepts content.js and lessons with CRLF line endings", r.code === 0, r.out);
  const r2 = run("build.mjs");
  check("rebuilding a CRLF checkout leaves content.js alone", r2.code === 0 && /^Unchanged /m.test(r2.out), r2.out);
  fs.writeFileSync(tmp(`${L}/python.md`), lesson);
  fs.writeFileSync(tmp(OUT), before);
}

// ---------- Drift warnings ----------
{
  const readme = readTmp("README.md");
  fs.writeFileSync(tmp("README.md"), sub(/\d+ lessons, \d+ interactive exercises/, "1 lessons, 1 interactive exercises")(readme));
  let r = run("build.mjs", "--check");
  check("warns when the README totals drift", r.code === 0 && r.out.includes(`README.md says "1 lessons`), r.out);
  fs.writeFileSync(tmp("README.md"), sub(/^(\*\*Languages:\*\*.*?)\bGo\b/m, "$1")(readme));
  r = run("build.mjs", "--check");
  check("warns when the README language list drifts", r.code === 0 && r.out.includes("does not mention Go"), r.out);
  fs.writeFileSync(tmp("README.md"), readme);
}

// ---------- new-lesson.mjs ----------
{
  const r = run("new-lesson.mjs", "99999", "test-lesson", "python");
  const dir = "content/lessons/cwe-99999-test-lesson";
  check("new-lesson.mjs creates lesson.md and the example",
    r.code === 0 && fs.existsSync(tmp(`${dir}/lesson.md`)) && fs.existsSync(tmp(`${dir}/python.md`)), r.out);
  const lesson = fs.existsSync(tmp(`${dir}/lesson.md`)) ? readTmp(`${dir}/lesson.md`) : "";
  const categories = [...fs.readFileSync(path.join(ROOT, "content/categories.md"), "utf8").matchAll(/^## (.+)$/gm)].map((m) => m[1]);
  check("new-lesson.mjs lists every category in the template", categories.every((c) => lesson.includes(c)), lesson);
  check("new-lesson.mjs starts lesson.md with a Sources comment", /^<!--\s*Sources:/.test(lesson), lesson);

  const b = run("build.mjs");
  for (const expected of [`missing "name"`, `missing "short"`, `missing "category"`, `missing "## summary" section`, "missing code block"]) {
    check(`build rejects the unfilled template: ${expected}`, b.code === 1 && b.out.includes(expected), b.out);
  }

  fs.writeFileSync(tmp(`${dir}/python.md`), "keep me");
  const again = run("new-lesson.mjs", "99999", "python");
  check("new-lesson.mjs never overwrites a file", again.code === 0 && readTmp(`${dir}/python.md`) === "keep me" && again.out.includes("exists, left alone"), again.out);
  const bad = run("new-lesson.mjs", "99998");
  const zero = run("new-lesson.mjs", "089", "sql", "python");
  check("new-lesson.mjs rejects a CWE id with a leading zero", zero.code === 1 && zero.out.includes("usage:"), zero.out);
  check("new-lesson.mjs asks for a slug for a new lesson", bad.code === 1 && bad.out.includes("give a slug"), bad.out);
  fs.rmSync(tmp(dir), { recursive: true });
  check("content.js left alone by the failed builds", readTmp(OUT) === before);
}

// ---------- The site's text renderer ----------
// inline() in assets/js/app.js, read the same way the build reads it.
{
  const inline = project.inlineRenderer();
  check("inline() can be read from assets/js/app.js", Boolean(inline));
  for (const [text, html] of inline ? [
    ["a **b** *c* `d`", "a <strong>b</strong> <em>c</em> <code>d</code>"],
    ["[t](https://x.test/a)", '<a href="https://x.test/a" target="_blank" rel="noopener">t</a>'],
    ["`<b>` & <i>", "<code>&lt;b&gt;</code> &amp; &lt;i&gt;"],
    ["`/a/**` and `/b/**`", "<code>/a/**</code> and <code>/b/**</code>"],
    ["**Several `.*` in a row**", "<strong>Several <code>.*</code> in a row</strong>"],
    ["`*a*` 2 * 3 * 4", "<code>*a*</code> 2 * 3 * 4"],
  ] : []) check(`inline() renders ${text}`, inline(text) === html, `expected ${html}\ngot      ${inline(text)}`);
}

// ---------- The site's syntax highlighter ----------
// highlight() in assets/js/highlight.js only adds colors. A slip in one of its patterns could drop,
// repeat or fail to escape characters in the code learners read, so for every example the text that is
// left without the color tags must be the example itself, and no other tag may appear.
{
  const window = {};
  vm.runInNewContext(fs.readFileSync(path.join(ROOT, "assets/js/highlight.js"), "utf8"), { window });
  const ENTITIES = { lt: "<", gt: ">", quot: '"', "#39": "'", amp: "&" };
  const shown = (html) => html.replace(/<span class="tok-[a-z]+">|<\/span>/g, "").replace(/&(lt|gt|quot|#39|amp);|[<>&]/g, (m, e) => (e ? ENTITIES[e] : "(unescaped)"));
  const data = JSON.parse(before.replace(/^[^\n]*\nwindow\.SCA_CONTENT = /, "").replace(/;\n$/, ""));
  for (const l of data.languages) {
    const altered = Object.entries(l.examples).flatMap(([id, ex]) => ["vulnerable", "secure"]
      .filter((k) => window.SCAHighlight.highlight(ex[k].code, l.id).map(shown).join("\n") !== ex[k].code)
      .map((k) => `CWE-${id} ${k}`));
    check(`highlight() shows every ${l.id} example unaltered`, !altered.length, altered.join(", "));
  }
}

// ---------- The syntax check for examples (scripts/lib/syntax.mjs) ----------
// Valid code that a naive check would reject, and slips it must find, per language.
for (const l of fs.readdirSync(project.LANGUAGES).filter((f) => f.endsWith(".md")).map((f) => f.slice(0, -3))) {
  check(`syntaxProblem() checks ${l} code`, syntaxProblem("f(1;\n", l) !== null, `add "${l}" to SKIP in scripts/lib/syntax.mjs`);
}
for (const [lang, code] of [
  ["javascript", `import fs, { x } from "node:fs";\nimport {\n  y,\n} from 'y';\nimport "z";\nexport default class A {}\nexport const r = /[(]/;\nawait x(import.meta.url);`],
  ["python", `# don't (\nx = """ ( " """\ny = ')' + f"{x}"`],
  ["java", `char c = '('; // it's {\nString s = """\n  { " (\n  """;`],
  ["csharp", `var p = @"C:\\"; var q = $@"a ""("" b"; /* ( */`],
  ["cpp", `char c = '"'; const char *s = R"({ " )"; f(c);`],
  ["go", "r := '('\ns := `{ \" (`"],
  ["php", `#[A] # it's (\n$a = "it's {\n("; // ( ?>\n<p title="<?= f(')') ?>">`],
]) check(`syntaxProblem() accepts valid ${lang} code`, syntaxProblem(code, lang) === null, `${syntaxProblem(code, lang)}`);
check("syntaxProblem() reports the line of a JavaScript error", /^line 3: /.test(syntaxProblem('import a from "a";\nf();\nlet = = 1;', "javascript")), syntaxProblem('import a from "a";\nf();\nlet = = 1;', "javascript"));
check("syntaxProblem() reports the line of a mismatched bracket", syntaxProblem("f();\ng(];", "java") === `line 2: "]" doesn't match an open bracket`);

// ---------- CONTRIBUTING.md documents the format the code accepts ----------
// The field tables, section headings, payload lab ids and highlighter languages in CONTRIBUTING.md
// are written by hand; compare them with what lib/project.mjs and assets/js/ actually define, so adding a
// field, a lab or a highlighter language without documenting it (or the reverse) is caught.
{
  const contributing = fs.readFileSync(path.join(ROOT, "CONTRIBUTING.md"), "utf8");
  // The format constants build.mjs validates against (defined in scripts/lib/project.mjs).
  const list = (name) => {
    if (!Array.isArray(project[name])) throw new Error(`scripts/lib/project.mjs no longer exports ${name} as an array; update scripts/test-tooling.mjs`);
    return project[name];
  };
  // The "| `field` | ..." rows of the table under one "## " heading of CONTRIBUTING.md.
  const tableFields = (heading) => {
    // Drop fenced examples first: their "## Vulnerable" etc. are not headings of CONTRIBUTING.md.
    const prose = contributing.replace(/^````[\s\S]*?^````$/gm, "").replace(/^```[\s\S]*?^```$/gm, "");
    const part = prose.split(/^## /m).find((s) => s.startsWith(heading + "\n"));
    if (!part) throw new Error(`CONTRIBUTING.md has no "## ${heading}" section; update scripts/test-tooling.mjs`);
    return [...part.matchAll(/^\| `([^`]+)` \|/gm)].map((x) => x[1]);
  };
  const same = (a, b) => [...a].sort().join() === [...b].sort().join();
  for (const [heading, constant] of [["Add a new weakness", "CWE_META"], ["Add a code example", "EXAMPLE_META"], ["Add a new language", "LANGUAGE_META"]]) {
    const documented = tableFields(heading);
    const accepted = list(constant);
    check(`CONTRIBUTING.md "${heading}" table lists exactly the fields build.mjs accepts (${constant})`, same(documented, accepted),
      `documented: ${documented.join(", ")}\naccepted:   ${accepted.join(", ")}`);
  }
  for (const s of [...list("CWE_SECTIONS"), ...list("EXAMPLE_SECTIONS")]) {
    const heading = `## ${s[0].toUpperCase()}${s.slice(1)}`;
    check(`CONTRIBUTING.md mentions the "${heading}" section`, contributing.includes("`" + heading + "`"));
  }
  for (const a of list("APPLICABILITY")) check(`CONTRIBUTING.md mentions applicability "${a}"`, contributing.includes("`" + a + "`"));

  // Ids in backticks on the line that introduces them, e.g. "Payload lab id: `sqli`, `xss` ...".
  const idsOn = (marker) => {
    const line = contributing.split("\n").find((l) => l.includes(marker));
    if (!line) throw new Error(`CONTRIBUTING.md has no line containing "${marker}"; update scripts/test-tooling.mjs`);
    return [...line.slice(line.indexOf(marker)).split(/[;(]/)[0].matchAll(/`([\w#+-]+)`/g)].map((x) => x[1]);
  };
  const labs = project.playgroundIds() || [];
  check("CONTRIBUTING.md lists exactly the payload lab ids in assets/js/playgrounds.js", labs.length > 0 && same(idsOn("Payload lab id:"), labs),
    `documented: ${idsOn("Payload lab id:").join(", ")}\ndefined:    ${labs.join(", ")}`);
  const highlighted = project.highlighterLanguages() || [];
  check("CONTRIBUTING.md lists exactly the highlighter languages in assets/js/highlight.js", highlighted.length > 0 && same(idsOn("The highlighter knows"), highlighted),
    `documented: ${idsOn("The highlighter knows").join(", ")}\ndefined:    ${highlighted.join(", ")}`);
}

// ---------- Paths the docs mention exist ----------
// Repository paths in README.md and CONTRIBUTING.md, e.g. `assets/js/app.js` or scripts/build.mjs.
// Placeholders such as content/lessons/<lesson>/<lang>.md are checked up to the first "<".
for (const doc of ["README.md", "CONTRIBUTING.md"]) {
  const text = fs.readFileSync(path.join(ROOT, doc), "utf8");
  const paths = new Set([...text.matchAll(/(?<![\w./-])((?:\.github|assets|content|scripts)\/[\w./-]*)(<?)/g)]
    .map((m) => (m[2] ? m[1].replace(/[^/]*$/, "") : m[1]).replace(/\.$/, "")));
  for (const p of paths) {
    check(`${doc} mentions ${p}, which exists`, fs.existsSync(path.join(ROOT, p)));
  }
}

// The reverse: README.md's "Project layout" lists every script and hand-written site file.
{
  const layout = fs.readFileSync(path.join(ROOT, "README.md"), "utf8").split(/^## Project layout$/m)[1]?.split(/^## /m)[0] || "";
  for (const dir of ["scripts", "scripts/lib", "assets/js", "assets/css", ".github/workflows"]) {
    for (const e of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
      if (!e.isFile() || e.name.startsWith(".")) continue;
      check(`README.md "Project layout" lists ${dir}/${e.name}`, layout.split("\n").some((l) => l.startsWith(`${dir}/${e.name} `)));
    }
  }
}

// Links to a section, such as [edit one](#edit-an-existing-lesson), use the anchor GitHub derives
// from its heading, so renaming a heading breaks them without any other sign.
for (const doc of ["README.md", "CONTRIBUTING.md"]) {
  const text = fs.readFileSync(path.join(ROOT, doc), "utf8").replace(/^(`{3,})[^\n]*\n[\s\S]*?^\1$/gm, "");
  const anchors = new Set([...text.matchAll(/^#+ (.+)$/gm)].map((m) => m[1].toLowerCase().replace(/[^\w\- ]/g, "").replace(/ /g, "-")));
  for (const [, anchor] of text.matchAll(/\]\(#([^)]*)\)/g)) check(`${doc} links to #${anchor}, which exists`, anchors.has(anchor));
}

// ---------- The Playwright version is the same everywhere ----------
// CI pins it in check.yml; the install commands in the docs must name the same version.
{
  const pinned = project.pinnedPlaywright();
  check(".github/workflows/check.yml pins a Playwright version", Boolean(pinned));
  for (const doc of ["README.md", "CONTRIBUTING.md", "scripts/smoke.mjs"]) {
    const text = fs.readFileSync(path.join(ROOT, doc), "utf8");
    // Skip smoke.mjs's own `playwright${...}` template, which fills in the version from check.yml.
    const installs = [...text.matchAll(/npm install[^\n`]*?\bplaywright(@[\w.-]*)?/g)].filter((m) => text[m.index + m[0].length] !== "$");
    check(`${doc} has a Playwright install command`, installs.length > 0);
    for (const m of installs) {
      check(`${doc} installs the Playwright version CI uses (${pinned})`, m[1] === `@${pinned}`, m[0]);
    }
  }
}

// ---------- package.json shortcuts match the scripts and CI ----------
// package.json has no dependencies; its "scripts" are shortcuts (npm test, npm start, ...) for the
// node commands. Check that each one names a script that exists, and that `npm test` runs the same
// commands as the "check" job in .github/workflows/check.yml, so the shortcut and CI can't drift.
{
  let pkg = null;
  try { pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")); } catch (e) { check("package.json is valid JSON", false, e.message); }
  if (pkg) {
    check("package.json declares no dependencies (the site and the build need none)",
      !["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"].some((k) => pkg[k] && Object.keys(pkg[k]).length));
    for (const [name, cmd] of Object.entries(pkg.scripts || {})) {
      for (const m of cmd.matchAll(/\bnode (\S+)/g)) check(`package.json script "${name}" runs ${m[1]}, which exists`, fs.existsSync(path.join(ROOT, m[1])));
    }
    const job = fs.readFileSync(path.join(ROOT, ".github/workflows/check.yml"), "utf8").split(/^  smoke:/m)[0];
    const ci = [...job.matchAll(/^\s+run: (node .*)$/gm)].map((m) => m[1].trim());
    const npmTest = (pkg.scripts?.test || "").split("&&").map((c) => c.trim());
    check('package.json "test" runs the same commands as the check job in .github/workflows/check.yml', ci.length > 0 && ci.join("\n") === npmTest.join("\n"),
      `npm test: ${npmTest.join(" && ")}\nCI:       ${ci.join(" && ")}`);
  }
}

// ---------- The local preview server (scripts/serve.mjs, scripts/lib/server.mjs) ----------
{
  const { spawn } = await import("node:child_process");
  const child = spawn(process.execPath, [tmp("scripts/serve.mjs"), "0"], { stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  const url = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), 10000);
    const onData = (d) => {
      out += d;
      const m = out.match(/Serving the site at (http:\/\/\S+\/) /);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("exit", () => { clearTimeout(timer); resolve(null); });
  });
  check("serve.mjs starts and prints the URL", Boolean(url), out);
  if (url) {
    const get = async (rel) => { try { const r = await fetch(url + rel); return { status: r.status, type: r.headers.get("content-type") || "", body: await r.text() }; } catch (e) { return { status: 0, type: "", body: e.message }; } };
    const index = await get("");
    check("serve.mjs serves index.html at /", index.status === 200 && index.type.startsWith("text/html") && index.body === readTmp("index.html"), `${index.status} ${index.type}`);
    const data = await get(OUT);
    check("serve.mjs serves assets/data/content.js as JavaScript", data.status === 200 && data.type.startsWith("text/javascript") && data.body === readTmp(OUT), `${data.status} ${data.type}`);
    check("serve.mjs answers 404 for a missing file", (await get("no-such-file.js")).status === 404);
    check("serve.mjs never serves files outside the repository", (await get("..%2f..%2f..%2fetc%2fpasswd")).status === 404);
    check("serve.mjs answers 400 for a malformed URL", (await get("%E0%A4%A")).status === 400);
  }
  child.kill();
  const badPort = run("serve.mjs", "not-a-port");
  check("serve.mjs rejects an invalid port", badPort.code === 2 && badPort.out.includes("is not a port number"), badPort.out);
}

if (failures.length) {
  for (const f of failures) console.error("FAIL:", f);
  console.error(`\n${failures.length} of ${failures.length + passed} checks failed.`);
  process.exit(1);
}
console.log(`OK: ${passed} tooling checks passed.`);
