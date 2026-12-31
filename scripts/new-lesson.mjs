#!/usr/bin/env node
// Creates the files for a new lesson (or new code examples for an existing one) from a template,
// so you don't have to copy the format out of CONTRIBUTING.md by hand. No dependencies:
//
//   node scripts/new-lesson.mjs <cwe-id> <slug> [lang ...]   new lesson folder content/lessons/cwe-<id>-<slug>/
//   node scripts/new-lesson.mjs <cwe-id> [lang ...]          add example files to the existing CWE-<id> folder
//
//   e.g. node scripts/new-lesson.mjs 601 open-redirect
//        node scripts/new-lesson.mjs 89 go
//
// Languages default to every language in content/languages/. Existing files are never overwritten.
// The new files are deliberately incomplete: `node scripts/build.mjs` fails and lists every field
// and section that still needs writing, so an unfinished lesson can't be shipped by accident.
// Delete the example files for languages you aren't writing yet; missing examples are only warnings.

import fs from "node:fs";
import path from "node:path";
import { ROOT, LESSONS, LANGUAGES, CATEGORIES, readMarkdown as read } from "./lib/project.mjs";

const die = (msg) => { console.error(`error: ${msg}`); process.exit(1); };
const rel = (p) => path.relative(ROOT, p);

const [id, ...rest] = process.argv.slice(2);
if (!id || !/^[1-9]\d*$/.test(id)) {
  die("usage: node scripts/new-lesson.mjs <cwe-id> [<slug>] [lang ...]   (e.g. 601 open-redirect)");
}

const langIds = fs.readdirSync(LANGUAGES).filter((f) => f.endsWith(".md")).map((f) => f.slice(0, -3)).sort();
const existing = fs.readdirSync(LESSONS).find((d) => d === `cwe-${id}` || d.startsWith(`cwe-${id}-`));

// The slug is only needed (and only allowed) for a new folder; it must not look like a language id.
let slug = null;
let langs = rest;
if (!existing) {
  slug = rest[0];
  langs = rest.slice(1);
  if (!slug || langIds.includes(slug)) die(`CWE-${id} has no lesson folder yet; give a slug, e.g. node scripts/new-lesson.mjs ${id} short-title`);
  if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug)) die(`slug must be lowercase letters, digits and dashes, got "${slug}"`);
}
for (const l of langs) if (!langIds.includes(l)) die(`unknown language "${l}" (known: ${langIds.join(", ")})`);
if (!langs.length) langs = langIds;

const dir = path.join(LESSONS, existing || `cwe-${id}-${slug}`);

// Next free course position, read from the existing lesson.md files, and the defined categories.
// HTML comments are ignored, as in the build (scripts/lib/content.mjs), so a commented-out line doesn't count.
const lessonFiles = fs.readdirSync(LESSONS)
  .map((d) => path.join(LESSONS, d, "lesson.md"))
  .filter((f) => fs.existsSync(f))
  .map(read);
const orders = lessonFiles.map((t) => Number((t.match(/^order:\s*(\d+)\s*$/m) || [])[1] || 0));
const categories = fs.existsSync(CATEGORIES)
  ? [...read(CATEGORIES).matchAll(/^##\s+(.+?)\s*$/gm)].map((m) => m[1])
  : [];

const lessonTemplate = `<!--
  Sources:
  https://cwe.mitre.org/data/definitions/${id}.html
  (Add a URL, or a precise reference such as a library version and file, for every incident, CVE and
  technical claim in this lesson. The site never shows this comment; it is for whoever edits the lesson next.)
-->
# CWE-${id}
order: ${Math.max(0, ...orders) + 1}
name:
short:
category:
<!--
  Fill in the fields above and the sections below; CONTRIBUTING.md ("Add a new weakness") explains each one.
  name:     the official CWE name, e.g. Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')
  short:    the short title shown on cards and tabs
  category: one of: ${categories.join(", ")} (a new one must be added to content/categories.md)
  Optional: add a "playground:" line for a payload lab (ids are in window.SCAPlaygrounds in assets/js/playgrounds.js).
  order is the lesson's position in the course; the next free number has been filled in.
-->

## Summary
<!-- What the weakness is: a few short paragraphs in plain language, then one attack step by step. -->

## Impact
<!-- What an attacker gains, and preferably one real incident (list its source at the top). -->

## Prevention
<!-- One "- " bullet per line. -->

## Quiz
<!--
Three to six questions, four options each; vary the position of the right answer.
Q: Question text?
- [ ] wrong answer
- [x] right answer
> Explanation shown after answering.
-->
`;

const exampleTemplate = (lang) => `# CWE-${id}
applicability: native
context:
<!--
  applicability: native, or limited when the runtime prevents the classic form (shows the language's memoryNote).
  context: optional short note on the setting, e.g. the framework used.
  Mark vulnerable lines with ">>> " and the fixed lines with "+++ " (marker, one space, then the line as written).
  See CONTRIBUTING.md ("Add a code example") for the rules.
-->

## Vulnerable
\`\`\`${lang}
\`\`\`

## Secure
\`\`\`${lang}
\`\`\`

## Why
<!-- What's wrong and how an attacker abuses it (1-3 sentences). -->

## Fix
<!-- Why the secure version works. -->
`;

const created = [];
const write = (file, text) => {
  if (fs.existsSync(file)) { console.log(`exists, left alone: ${rel(file)}`); return; }
  fs.writeFileSync(file, text);
  created.push(rel(file));
};

fs.mkdirSync(dir, { recursive: true });
if (!existing) write(path.join(dir, "lesson.md"), lessonTemplate);
for (const l of langs) write(path.join(dir, `${l}.md`), exampleTemplate(l));

for (const f of created) console.log(`created ${f}`);
if (created.length) {
  console.log(`\nNext: fill them in, then run "node scripts/build.mjs"; until every field and section is written it`);
  console.log(`fails and lists what is missing. Delete example files for languages you aren't writing yet.`);
}
