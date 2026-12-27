// Shared by the scripts in scripts/: where things are, the content format the build accepts, and
// the few names that are defined outside content/ (in assets/js/ and the CI workflow).
// Each of these used to be written out separately in build.mjs, new-lesson.mjs, test-tooling.mjs
// and smoke.mjs; keeping them here means a change (say, to how playgrounds.js registers its labs)
// is made once. No dependencies, and nothing here writes to the repository.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// The repository root, resolved from this file's location (scripts/lib/), so the scripts work
// from any current directory. scripts/test-tooling.mjs runs copies of the scripts in a temporary
// folder; those copies import their own copy of this file and so work on the temporary root.
export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
export const CONTENT = path.join(ROOT, "content");
export const LESSONS = path.join(CONTENT, "lessons");
export const LANGUAGES = path.join(CONTENT, "languages");
export const CATEGORIES = path.join(CONTENT, "categories.md");
export const OUT = path.join(ROOT, "assets", "data", "content.js");

// The content format: allowed fields and "## " sections, in the order the sections must appear.
// CONTRIBUTING.md documents each one; scripts/test-tooling.mjs checks that it lists exactly these.
export const CWE_META = ["order", "name", "short", "category", "playground"];
export const CWE_SECTIONS = ["summary", "impact", "prevention", "quiz"];
export const EXAMPLE_META = ["applicability", "context"];
export const EXAMPLE_SECTIONS = ["vulnerable", "secure", "why", "fix"];
export const APPLICABILITY = ["native", "limited"];
export const LANGUAGE_META = ["id", "name", "ext", "order", "frameworks", "memoryNote"];
// The tag after an example's opening ``` (for editors and GitHub's preview; the site highlights by
// language id) must be the example's language id, or one of these extra tags for that language.
export const FENCE_ALIASES = { cpp: ["c"] }; // plain-C examples in cpp.md are tagged c
// Code in examples is indented with spaces, except in these languages, whose standard formatter
// indents with tabs (gofmt). assets/css/styles.css renders a tab 4 columns wide.
export const TAB_INDENTED = ["go"];

// A content file as the build sees it: LF line endings, HTML comments (contributor notes) removed.
export const readMarkdown = (file) =>
  fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n").replace(/<!--[\s\S]*?-->/g, "");

const readRoot = (rel) => fs.readFileSync(path.join(ROOT, rel), "utf8");

// Payload lab ids, from `window.SCAPlaygrounds = { sqli, xss, ... }` in assets/js/playgrounds.js.
// Returns null if that line can no longer be found, so callers can skip (or fail) the check.
export function playgroundIds() {
  const m = readRoot("assets/js/playgrounds.js").match(/window\.SCAPlaygrounds\s*=\s*\{([^}]*)\}/);
  return m ? m[1].split(",").map((p) => p.split(":")[0].trim()).filter(Boolean) : null;
}

// Language ids with a keyword list in `const KW = { ... }` in assets/js/highlight.js, or null.
export function highlighterLanguages() {
  const m = readRoot("assets/js/highlight.js").match(/const KW = \{([\s\S]*?)\n\s*\};/);
  return m ? [...m[1].matchAll(/^\s*([\w#+-]+):/gm)].map((x) => x[1]) : null;
}

// The site's own inline-Markdown renderer: `function inline(text)` in assets/js/app.js, as a function
// from text to HTML, so the build checks lesson text against what learners will really see. Or null.
export function inlineRenderer() {
  const m = readRoot("assets/js/app.js").match(/^( *)function inline\(text\) \{\n[\s\S]*?\n\1\}/m);
  if (!m) return null;
  const esc = (t) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  return new Function("esc", `"use strict"; ${m[0]}; return inline;`)(esc);
}

// The Playwright version CI installs for the smoke test (pinned in .github/workflows/check.yml,
// the one place it is set), or undefined.
export function pinnedPlaywright() {
  return (readRoot(".github/workflows/check.yml").match(/\bplaywright@(\d[\w.-]*)/) || [])[1];
}
