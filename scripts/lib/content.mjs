// The content format: reads content/ and validates it, returning the data the site renders
// (assets/data/content.js is this data as JSON) together with every problem found. No
// dependencies, and nothing here writes to the repository; scripts/build.mjs is the command that
// runs it, reports the problems and writes content.js.
//
//   content/languages/<lang>.md                 -> one language (front matter only)
//   content/categories.md                       -> lesson categories and their "Hint" text
//   content/lessons/cwe-<id>-<slug>/lesson.md   -> weakness text + quiz ("# CWE-<id>" section)
//   content/lessons/cwe-<id>-<slug>/<lang>.md   -> that weakness's code example in one language
//
// The format of each file is documented in CONTRIBUTING.md. A new validation rule goes here,
// with an error (malformed content, the build fails) or a warning (a gap, such as a missing
// example); add a case for it to BROKEN, SCENARIOS or WARNINGS in scripts/test-tooling.mjs.

import fs from "node:fs";
import path from "node:path";
import {
  ROOT, CONTENT, LANGUAGES, CATEGORIES, LESSONS, readMarkdown, playgroundIds, highlighterLanguages, inlineRenderer,
  CWE_META, CWE_SECTIONS, EXAMPLE_META, EXAMPLE_SECTIONS, APPLICABILITY, LANGUAGE_META, FENCE_ALIASES,
  TAB_INDENTED,
} from "./project.mjs";
import { syntaxProblem } from "./syntax.mjs";

// The allowed fields and sections (CWE_META, CWE_SECTIONS, ...) are defined in ./project.mjs,
// which the other scripts share. See CONTRIBUTING.md for what each field means.

// Per-run state, reset by loadContent(): the problems found so far, and the names and the text
// renderer defined in assets/js/ that lessons and languages are checked against.
let errors = [];
let warnings = [];
let PLAYGROUNDS = null;
let HIGHLIGHT_LANGS = null;
let renderInline = null;
let categoryNames = new Set();
const err = (file, msg) => errors.push(`${path.relative(ROOT, file)}: ${msg}`);
const warn = (msg) => warnings.push(msg);

// Whitespace every content file follows, so diffs only show real changes: no trailing spaces or
// tabs (the site has no use for them, and they hide in code blocks), and exactly one newline at the
// end. CRLF line endings are accepted (a Windows checkout); .editorconfig sets editors up for this.
function checkWhitespace(file) {
  const text = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
  const lines = text.split("\n");
  const trailing = lines.findIndex((l) => /[ \t]$/.test(l));
  if (trailing >= 0) err(file, `line ${trailing + 1} ends with spaces or tabs; remove them`);
  if (!text.endsWith("\n")) err(file, "the file must end with a newline");
  else if (/\n\s*\n$/.test(text)) err(file, "the file ends with blank lines; end it with a single newline");
}

// Leftovers no content file should have, wherever they are: the lines git adds around a merge
// conflict, which would be published as lesson text or code, and characters nobody can see in an
// editor (often pasted along with code from a web page), which break code a learner copies.
const CONFLICT = /^(?:(?:<{7}|>{7}|\|{7})(?: .*)?|={7})$/;
const INVISIBLE = /[\u0000-\u0008\u000b-\u001f\u007f-\u00a0\u00ad\u200b\u200e\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/;
function checkLeftovers(file) {
  const lines = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n").split("\n");
  const conflict = lines.findIndex((l) => CONFLICT.test(l));
  if (conflict >= 0) err(file, `line ${conflict + 1} is a leftover merge conflict marker: ${lines[conflict].slice(0, 40)}`);
  lines.forEach((l, i) => {
    const m = l.match(INVISIBLE);
    if (!m) return;
    const code = m[0].codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
    err(file, `line ${i + 1} contains an invisible character (U+${code}) at column ${m.index + 1}; remove it, or use a normal space`);
  });
}

// HTML comments are notes for contributors and are removed before parsing, everywhere in the file.
// So one inside a code block would silently vanish from the example, and one that is never closed
// would be published as lesson text.
function checkComments(file) {
  const text = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
  let kept = "";
  let at = 0;
  for (const m of text.matchAll(/<!--[\s\S]*?-->/g)) {
    kept += text.slice(at, m.index);
    at = m.index + m[0].length;
    if ((kept.match(/^```/gm) || []).length % 2) {
      err(file, `HTML comment inside a code block would be removed from the example: ${m[0].replace(/\s+/g, " ").slice(0, 60)}`);
    }
  }
  kept += text.slice(at);
  const open = kept.match(/^[ \t]*<!--.*$/m);
  if (open) err(file, `HTML comment is never closed with "-->": ${open[0].trim().slice(0, 60)}`);
}
const read = (file) => { checkWhitespace(file); checkLeftovers(file); checkComments(file); return readMarkdown(file); };

// The entries of a content folder, sorted. Hidden files are skipped: they are never lessons, and the
// operating system or an editor creates them (.DS_Store, .lesson.md.swp) without anyone noticing.
const list = (dir) => fs.readdirSync(dir).filter((name) => !name.startsWith(".")).sort();

// Names defined in the front-end, read from the JS so they never drift out of sync.
// If the pattern stops matching, the check is skipped (warning) rather than failing the build.
function jsKeys(rel, names) {
  if (!names) { warn(`could not read names from ${rel}; skipping that check`); return null; }
  return new Set(names);
}

function parseFrontMatter(text, file) {
  const m = text.match(/^\s*---\n([\s\S]*?)\n---\n/);
  if (!m) return { meta: null, body: text };
  const lines = m[1].split("\n");
  for (const l of lines) {
    if (l.trim() && !/^[A-Za-z][\w-]*:/.test(l)) err(file, `front matter: expected "field: value" on one line, got: ${l.trim().slice(0, 60)}`);
  }
  return { meta: parseKeyValues(lines, file, "front matter"), body: text.slice(m[0].length) };
}

// A field given twice would silently keep only the last value, so that is an error.
function parseKeyValues(lines, file, what) {
  const out = {};
  for (const line of lines) {
    const m = line.match(/^([A-Za-z][\w-]*):\s*(.*)$/);
    if (!m) continue;
    if (m[1] in out) err(file, `${what}: field "${m[1]}" is given more than once`);
    out[m[1]] = m[2].trim();
  }
  return out;
}

// Split a body into "# CWE-<id>" sections, each with metadata + "## " subsections.
function parseSections(body, file) {
  const sections = [];
  let current = null;
  let sub = null;
  let inFence = false;
  for (const line of body.split("\n")) {
    if (line.startsWith("```")) inFence = !inFence;
    const h1 = !inFence && line.match(/^#\s+CWE-(\d+)\s*$/);
    if (h1) {
      current = { id: h1[1], metaLines: [], subs: {}, order: [] };
      sections.push(current);
      sub = null;
      continue;
    }
    if (!current) {
      if (line.trim()) err(file, `text outside a "# CWE-" section: ${line.slice(0, 60)}`);
      continue;
    }
    const h2 = !inFence && line.match(/^##\s+(.+?)\s*$/);
    if (h2) {
      sub = h2[1].toLowerCase();
      // A repeated heading would silently replace the text under the first one.
      if (sub in current.subs) err(file, `CWE-${current.id}: "## ${h2[1]}" appears more than once`);
      current.subs[sub] = [];
      current.order.push(sub);
      continue;
    }
    if (sub) current.subs[sub].push(line);
    else current.metaLines.push(line);
  }
  if (inFence) err(file, "unclosed ``` code fence");
  return sections.map((s) => ({
    id: s.id,
    file,
    metaLines: s.metaLines,
    meta: parseKeyValues(s.metaLines, file, `CWE-${s.id}`),
    sectionOrder: s.order,
    subs: Object.fromEntries(Object.entries(s.subs).map(([k, v]) => [k, v.join("\n").trim()])),
  }));
}

// A line with nothing to spot: only brackets and punctuation, or only a comment.
function hasNoCode(line, langId) {
  const bare = line.replace(/\/\*.*?\*\//g, ""); // code may follow a closed /* comment */
  return !/\w/.test(bare) || /^\s*(?:\/\/|\/\*)/.test(bare) || (["python", "php"].includes(langId) && /^\s*#(?!\[)/.test(bare));
}

// Line markers: ">>> " marks vulnerable lines, "+++ " highlights fixed lines.
const MARKERS = [">>>", "+++"];

function extractCode(text, marker, file, where, langId) {
  const m = text.match(/```([\w#+-]*)\n([\s\S]*?)\n```/);
  if (!m) {
    err(file, `${where}: missing code block`);
    return null;
  }
  // One tag per language keeps the examples consistent (the site ignores it and highlights by id).
  const tags = [langId, ...(FENCE_ALIASES[langId] || [])];
  if (!tags.includes(m[1])) err(file, `${where}: the code block must open with \`\`\`${tags.join(" or ```")}, got "\`\`\`${m[1]}"`);
  // Anything besides the one code block would be silently dropped.
  const rest = text.replace(m[0], "").trim();
  if (rest) err(file, `${where}: only one code block is allowed here, found extra content: ${rest.slice(0, 60)}`);
  const other = MARKERS.find((x) => x !== marker);
  // One indentation style per language, so pasted code that mixes tabs and spaces is caught.
  const tabs = TAB_INDENTED.includes(langId);
  const lines = [];
  const marked = [];
  for (const raw of m[2].split("\n")) {
    if (raw.startsWith(other + " ") || raw === other) {
      err(file, `${where}: "${other} " is not used in this block (use "${marker} ")`);
    } else if (MARKERS.some((x) => raw.startsWith(x) && raw.length > x.length && raw[x.length] !== " ")) {
      err(file, `${where}: marker needs a space after it: ${raw.slice(0, 40)}`);
    } else if (/^\s+(?:>>>|\+\+\+)(?: |$)/.test(raw)) {
      // Not read as a marker, so it would be shown as part of the code.
      err(file, `${where}: a marker must be at the very start of the line, before the indentation: ${raw.trim().slice(0, 40)}`);
    }
    if (raw.startsWith(marker + " ") || raw === marker) {
      const line = raw.slice(marker.length + 1);
      // A marked blank line can't be meaningfully picked in "Spot the bug" or highlighted.
      if (!line.trim()) err(file, `${where}: "${marker}" marks an empty line (line ${lines.length + 1}); mark only lines with code`);
      // Any marked line on its own counts as solving the exercise. (Secure may highlight a whole added block.)
      else if (marker === ">>>" && hasNoCode(line, langId)) err(file, `${where}: ">>>" marks a line without code of its own, which would count as a right answer: ${line.trim().slice(0, 40)}`);
      marked.push(lines.length + 1);
      lines.push(line);
    } else {
      lines.push(raw);
    }
    const indent = lines[lines.length - 1].match(/^[ \t]*/)[0];
    if (tabs ? indent.startsWith(" ") : indent.includes("\t")) {
      err(file, `${where}: line ${lines.length} is indented with ${tabs ? "spaces" : "a tab"}; ${langId} code is indented with ${tabs ? "tabs (as gofmt does)" : "spaces"}`);
    }
  }
  // Blank lines around the code would be shown, and numbered, as part of the example.
  if (!lines[0].trim() || !lines[lines.length - 1].trim()) err(file, `${where}: the code block starts or ends with a blank line; remove it`);
  const code = lines.join("\n");
  // Exact for JavaScript, so an error; the bracket count used for other languages can be fooled by
  // unusual syntax or a deliberately partial snippet, so only a warning.
  const problem = syntaxProblem(code, langId);
  if (problem && langId === "javascript") err(file, `${where}: not valid JavaScript, ${problem}`);
  else if (problem) warn(`${path.relative(ROOT, file)}: ${where}: ${problem}`);
  return { lang: m[1], code, marked };
}

// Report typos in metadata keys and "## " headings, which would otherwise be silently ignored.
function checkKeys(s, allowedMeta, allowedSections, what) {
  for (const line of s.metaLines) {
    const t = line.trim();
    if (!t) continue;
    const m = t.match(/^([A-Za-z][\w-]*):/);
    if (!m) err(s.file, `${what}: unexpected line before the first "## " heading: ${t.slice(0, 60)}`);
    else if (!allowedMeta.includes(m[1])) err(s.file, `${what}: unknown field "${m[1]}" (allowed: ${allowedMeta.join(", ")})`);
  }
  for (const k of Object.keys(s.subs)) {
    if (!allowedSections.includes(k)) err(s.file, `${what}: unknown section "## ${k}" (allowed: ${allowedSections.join(", ")})`);
  }
  // Every lesson and example uses the same section order, so files read alike and diff cleanly.
  const known = s.sectionOrder.filter((k) => allowedSections.includes(k));
  const expected = allowedSections.filter((k) => known.includes(k));
  if (known.join() !== expected.join()) {
    const title = (k) => `## ${k[0].toUpperCase()}${k.slice(1)}`;
    err(s.file, `${what}: sections must be in the order ${allowedSections.map(title).join(", ")} (found ${known.map(title).join(", ")})`);
  }
}

function checkNumber(file, what, key, value) {
  if (value && !Number.isFinite(Number(value))) err(file, `${what}: "${key}" must be a number, got "${value}"`);
}

// Prose fields are rendered by the tiny inline-Markdown renderer in assets/js/app.js
// (`code`, **bold**, *italic*, [text](https://...), blank line = new paragraph).
// Catch markup that renderer would show literally instead of formatting.
const UNSUPPORTED = [
  [/(?<!\w)(_{1,2})[^\s_](?:[^_]*[^\s_])?\1(?!\w)/, "use *italic* or **bold**, or put a name like __init__ in backticks"],
  [/!\[[^\]]*\]\(\)/, "images are not supported"],
  [/\[[^\]]+\]\s+\(https?:/, "a link has no space between ] and ("],
  [/~~[^~\s][^~]*~~/, "strikethrough is not supported"],
  [/\\[*_`[\]()#~\\-]/, "there are no backslash escapes; put the text in backticks"],
  [/\[[^\]]+\]\[[^\]]*\]/, "write the URL in the link itself: [text](https://...)"],
  [/(?<!\[)\bhttps?:\/\/\S*/, "a bare URL isn't clickable; use [text](https://...), or backticks for an example URL"],
  [/&(?:[a-z][a-z0-9]+|#\d+|#x[\da-f]+);/i, "type the character itself instead of an HTML entity"],
];
function checkInline(file, where, text) {
  if (!text) return;
  for (const para of text.split(/\n{2,}/)) {
    const reported = errors.length;
    const snippet = para.replace(/\s+/g, " ").trim().slice(0, 60);
    if ((para.match(/`/g) || []).length % 2) err(file, `${where}: unbalanced \` (inline code must open and close in the same paragraph): ${snippet}`);
    const prose = para.replace(/`[^`]*`/g, "");
    if ((prose.match(/\*\*/g) || []).length % 2) err(file, `${where}: unbalanced ** (bold must open and close in the same paragraph): ${snippet}`);
    for (const m of prose.matchAll(/\[[^\]]+\]\(([^)]*)\)/g)) {
      if (!/^https?:[^\s]+$/.test(m[1])) err(file, `${where}: links must be absolute http(s) URLs without spaces, got "${m[1]}"`);
      // The renderer ends the link at the first ")".
      else if (m[1].includes("(")) err(file, `${where}: write ( and ) inside a link's URL as %28 and %29, got "${m[1]}"`);
    }
    // Markdown and HTML that work elsewhere but that this renderer doesn't know.
    const text = prose.replace(/\]\([^)]*\)/g, "]()"); // a URL may contain _ or &
    for (const [pattern, advice] of UNSUPPORTED) {
      const m = text.match(pattern);
      if (m) err(file, `${where}: "${m[0].trim().slice(0, 40)}" would show literally on the site; ${advice}`);
    }
    // Lists, headings, quotes, tables, rules and code blocks: the renderer joins the lines of a paragraph.
    const block = para.match(/^[ \t]*(?:[-*+] |\d{1,2}[.)] |#{1,6} |> |\||```|([-*_])(?:[ \t]*\1){2,}[ \t]*$).*$/m);
    if (block) err(file, `${where}: lists, headings, quotes, tables, horizontal rules and code blocks are not supported in text: ${block[0].trim().slice(0, 60)}`);
    // Whatever the rules above miss: run the site's renderer and look for markup it left as is.
    else if (renderInline && errors.length === reported) {
      const shown = renderInline(para).replace(/<code>.*?<\/code>/gs, "").replace(/<[^>]+>/g, "");
      if (/\*\*|`/.test(shown)) err(file, `${where}: ** or \` would show literally on the site (e.g. a * inside bold text): ${snippet}`);
      // A * touching a word on one side only is italics that never close (or never open).
      else if (/(?<!\S)\*(?=[^\s*])|(?<=[^\s*])\*(?!\S)/.test(shown)) err(file, `${where}: a single * would show literally on the site; close the *italic*, or put the * in backticks: ${snippet}`);
    }
  }
}

// Fields the site escapes instead of rendering (titles, an example's context, category hints).
const hasMarkdown = (text) => /`|\*\*|\]\(/.test(text || "");

function parseBullets(text, file, what) {
  const lines = text.split("\n").filter((l) => l.trim());
  for (const l of lines) {
    if (!/^\s*-\s+/.test(l)) err(file, `${what} Prevention: every line must be a "- " bullet (one line per bullet): ${l.trim().slice(0, 60)}`);
    // The site shows one flat checklist, so a nested bullet would lose its level.
    else if (/^\s/.test(l)) err(file, `${what} Prevention: nested bullets are not supported; start the line with "- ": ${l.trim().slice(0, 60)}`);
  }
  return lines.filter((l) => /^\s*-\s+/.test(l)).map((l) => l.replace(/^\s*-\s+/, "").trim());
}

function parseQuiz(text, file, id) {
  const questions = [];
  let q = null;
  for (const line of text.split("\n")) {
    if (line.startsWith("Q:")) {
      q = { q: line.slice(2).trim(), options: [], answer: -1, explain: "" };
      if (!q.q) err(file, `CWE-${id} quiz: question ${questions.length + 1} has no text after "Q:"`);
      questions.push(q);
    } else if (q && /^- \[( |x)\] /.test(line)) {
      // An option after the explanation usually means the next question's "Q:" line is missing.
      if (q.explain) err(file, `CWE-${id} quiz "${q.q}": option after the "> " explanation (is a "Q:" line missing?): ${line.slice(0, 60)}`);
      if (line[3] === "x") {
        if (q.answer >= 0) err(file, `CWE-${id} quiz "${q.q}" has more than one answer marked [x]`);
        q.answer = q.options.length;
      }
      q.options.push(line.slice(6).trim());
    } else if (q && line.startsWith(">")) {
      q.explain += (q.explain ? " " : "") + line.slice(1).trim();
    } else if (line.trim()) {
      err(file, `CWE-${id} quiz: unrecognized line (expected "Q: ", "- [ ] ", "- [x] " or "> "): ${line.slice(0, 60)}`);
    }
  }
  for (const item of questions) {
    checkInline(file, `CWE-${id} quiz question`, item.q);
    item.options.forEach((o) => checkInline(file, `CWE-${id} quiz option`, o));
    checkInline(file, `CWE-${id} quiz explanation`, item.explain);
    if (!item.explain) warn(`CWE-${id} quiz "${item.q}" has no "> " explanation`);
    if (item.answer < 0) err(file, `CWE-${id} quiz "${item.q}" has no correct answer marked`);
    if (item.options.length < 2) err(file, `CWE-${id} quiz "${item.q}" needs at least 2 options`);
    const seen = new Set();
    for (const o of item.options) {
      const key = o.toLowerCase();
      if (seen.has(key)) err(file, `CWE-${id} quiz "${item.q}" lists the option "${o}" twice`);
      seen.add(key);
    }
  }
  // Learners soon notice when the answer is always in the same place.
  if (questions.length > 2 && questions[0].answer >= 0 && questions.every((x) => x.answer === questions[0].answer)) {
    warn(`CWE-${id} quiz: the correct answer is always option ${questions[0].answer + 1}; vary its position`);
  }
  const asked = new Set();
  for (const item of questions) {
    if (asked.has(item.q)) err(file, `CWE-${id} quiz asks "${item.q}" twice`);
    asked.add(item.q);
  }
  return questions;
}

// ---------- Lessons and examples ----------
// Parse a lesson file that must contain exactly one "# CWE-<id>" section with the folder's id.
function parseOne(file, id) {
  const sections = parseSections(read(file), file);
  if (sections.length !== 1) { err(file, `expected exactly one "# CWE-${id}" section, found ${sections.length}`); return null; }
  if (sections[0].id !== id) { err(file, `heading is "# CWE-${sections[0].id}" but the folder is for CWE-${id}`); return null; }
  return sections[0];
}

// Every lesson.md opens with a "<!-- Sources: ... -->" comment (or "Sources for the incident in
// Impact (...)") listing the lesson's own CWE entry and the URLs that back its claims, so a later
// editor can re-check them.
// The site never shows it (comments are stripped), so a missing one is a warning, not an error.
function checkSources(file, id) {
  const raw = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
  const m = raw.match(/^<!--\s*(Sources\b[\s\S]*?)-->/);
  if (!m) warn(`${path.relative(ROOT, file)}: no "<!-- Sources: ... -->" comment at the top; list where the CWE-${id} lesson's facts and incident come from (see CONTRIBUTING.md, "Add a new weakness")`);
  else if (!/https?:\/\//.test(m[1])) warn(`${path.relative(ROOT, file)}: the Sources comment lists no http(s) URL`);
  else if (!m[1].includes(`https://cwe.mitre.org/data/definitions/${id}.html`)) warn(`${path.relative(ROOT, file)}: the Sources comment doesn't list the lesson's own CWE entry, https://cwe.mitre.org/data/definitions/${id}.html`);
}

function buildCwe(s, file) {
  const what = `CWE-${s.id}`;
  checkKeys(s, CWE_META, CWE_SECTIONS, what);
  const need = ["order", "name", "short", "category"];
  for (const k of need) if (!s.meta[k]) err(file, `CWE-${s.id} missing "${k}"`);
  for (const k of ["name", "short"]) {
    if (hasMarkdown(s.meta[k])) err(file, `${what}: "${k}" is shown as plain text, so Markdown would appear literally`);
  }
  for (const k of CWE_SECTIONS) {
    if (!s.subs[k]) err(file, `CWE-${s.id} missing "## ${k}" section`);
  }
  // Plain digits only: scripts/new-lesson.mjs reads the same lines to find the next free position.
  if (s.meta.order && !/^[1-9]\d*$/.test(s.meta.order)) err(file, `${what}: "order" must be a positive whole number, got "${s.meta.order}"`);
  if (s.meta.playground && PLAYGROUNDS && !PLAYGROUNDS.has(s.meta.playground)) {
    err(file, `${what}: unknown playground "${s.meta.playground}" (defined in assets/js/playgrounds.js: ${[...PLAYGROUNDS].join(", ")})`);
  }
  if (s.meta.category && !categoryNames.has(s.meta.category)) {
    err(file, `${what}: unknown category "${s.meta.category}" (defined in content/categories.md: ${[...categoryNames].join(", ")})`);
  }
  checkInline(file, `${what} Summary`, s.subs.summary);
  checkInline(file, `${what} Impact`, s.subs.impact);
  const prevention = parseBullets(s.subs.prevention || "", file, what);
  prevention.forEach((p) => checkInline(file, `${what} Prevention`, p));
  return {
    id: s.id,
    order: Number(s.meta.order),
    name: s.meta.name,
    short: s.meta.short,
    category: s.meta.category,
    playground: s.meta.playground || null,
    summary: s.subs.summary || "",
    impact: s.subs.impact || "",
    prevention,
    quiz: parseQuiz(s.subs.quiz || "", file, s.id),
  };
}

function buildExample(s, src, langId) {
  checkKeys(s, EXAMPLE_META, EXAMPLE_SECTIONS, `CWE-${s.id}`);
  if (s.meta.applicability && !APPLICABILITY.includes(s.meta.applicability)) {
    err(src, `CWE-${s.id}: applicability must be one of ${APPLICABILITY.join(", ")}, got "${s.meta.applicability}"`);
  }
  // `context` is shown as plain text (escaped, not run through the inline-Markdown renderer).
  if (hasMarkdown(s.meta.context)) err(src, `CWE-${s.id}: context is shown as plain text, so Markdown would appear literally`);
  const vuln = s.subs.vulnerable && extractCode(s.subs.vulnerable, ">>>", src, `CWE-${s.id} Vulnerable`, langId);
  const secure = s.subs.secure && extractCode(s.subs.secure, "+++", src, `CWE-${s.id} Secure`, langId);
  if (!vuln || !secure) { err(src, `CWE-${s.id} needs "## Vulnerable" and "## Secure" code blocks`); return null; }
  if (!vuln.marked.length) err(src, `CWE-${s.id}: no vulnerable line marked with ">>> "`);
  // Identical blocks usually mean the fix was pasted into the wrong section (or not written yet).
  if (vuln.code.trim() === secure.code.trim()) err(src, `CWE-${s.id}: "## Vulnerable" and "## Secure" contain the same code`);
  if (!secure.marked.length) warn(`${path.relative(ROOT, src)}: secure code has no "+++ " highlighted lines`);
  if (!s.subs.why) err(src, `CWE-${s.id}: missing "## Why"`);
  if (!s.subs.fix) err(src, `CWE-${s.id}: missing "## Fix"`);
  checkInline(src, `CWE-${s.id} Why`, s.subs.why);
  checkInline(src, `CWE-${s.id} Fix`, s.subs.fix);
  return {
    applicability: s.meta.applicability || "native",
    context: s.meta.context || "",
    vulnerable: { code: vuln.code, lines: vuln.marked },
    secure: { code: secure.code, lines: secure.marked },
    why: s.subs.why || "",
    fix: s.subs.fix || "",
  };
}

// Reads and validates everything in content/. Returns { cwes, categories, languages } (sorted as
// the site shows them) plus `errors` (each "<file>: <reason>"; content with errors must not be
// published) and `warnings` (gaps worth fixing). With `verbose`, a language's missing examples are
// listed one file per line instead of in one summary line.
export function loadContent({ verbose = false } = {}) {
  errors = [];
  warnings = [];
  PLAYGROUNDS = jsKeys("assets/js/playgrounds.js", playgroundIds());
  HIGHLIGHT_LANGS = jsKeys("assets/js/highlight.js", highlighterLanguages());
  renderInline = inlineRenderer();
  if (!renderInline) warn("could not read inline() from assets/js/app.js; skipping the check that lesson text renders cleanly");

  // Anything else directly in content/ (say, a lesson folder created one level too high) would
  // otherwise be ignored without a word.
  const known = [LANGUAGES, CATEGORIES, LESSONS].map((p) => path.basename(p));
  for (const entry of list(CONTENT)) {
    if (!known.includes(entry)) err(path.join(CONTENT, entry), `unexpected file or folder; content/ holds only ${known.join(", ")}`);
  }

  // ---------- Languages ----------
  // content/languages/<id>.md holds only the front matter for one language.
  const langDir = LANGUAGES;
  const languages = [];
  for (const entry of list(langDir)) {
    const file = path.join(langDir, entry);
    if (!entry.endsWith(".md")) { err(file, "unexpected file (expected <language id>.md)"); continue; }
    const { meta, body } = parseFrontMatter(read(file), file);
    if (!meta || !meta.id || !meta.name) {
      err(file, "language file needs front matter with at least id and name");
      continue;
    }
    for (const k of Object.keys(meta)) {
      if (!LANGUAGE_META.includes(k)) err(file, `unknown front matter field "${k}" (allowed: ${LANGUAGE_META.join(", ")})`);
    }
    if (entry !== `${meta.id}.md`) err(file, `file name must match the language id ("${meta.id}.md")`);
    // The id is part of every lesson's address (#/cwe/89/<id>) and a file name.
    if (!/^[a-z][a-z0-9-]*$/.test(meta.id)) err(file, `language id must be lowercase letters, digits and dashes, starting with a letter, got "${meta.id}"`);
    if (hasMarkdown(meta.name)) err(file, `"name" is shown as plain text, so Markdown would appear literally`);
    if (meta.id === "lesson") err(file, `"lesson" is reserved (lesson.md holds the weakness text)`);
    if (body.trim()) err(file, `only front matter belongs here; examples go in content/lessons/<lesson>/${meta.id}.md`);
    checkNumber(file, "front matter", "order", meta.order);
    checkInline(file, "memoryNote", meta.memoryNote);
    if (languages.some((l) => l.id === meta.id)) err(file, `duplicate language id "${meta.id}"`);
    for (const key of ["name", "order"]) {
      const twin = meta[key] && languages.find((l) => String(l[key]) === String(key === "order" ? Number(meta.order) : meta.name));
      if (twin) err(file, `has the same "${key}" as ${twin.id}.md: ${meta[key]}`);
    }
    if (HIGHLIGHT_LANGS && !HIGHLIGHT_LANGS.has(meta.id)) {
      warn(`${meta.id}: no keyword list in assets/js/highlight.js; code is shown without keyword highlighting`);
    }
    languages.push({
      id: meta.id,
      name: meta.name,
      ext: meta.ext || meta.id,
      order: Number(meta.order || 99),
      frameworks: meta.frameworks || "",
      memoryNote: meta.memoryNote || "",
      examples: {},
    });
  }
  const langById = new Map(languages.map((l) => [l.id, l]));

  // ---------- Categories ----------
  // content/categories.md: one "## <category name>" heading per category, followed by the hint
  // shown in "Spot the bug" (plain text; line breaks inside it are joined with spaces).
  const categoriesFile = CATEGORIES;
  const categories = [];
  if (!fs.existsSync(categoriesFile)) {
    err(categoriesFile, "missing (lists the lesson categories and their hints)");
  } else {
    let cat = null;
    for (const line of read(categoriesFile).split("\n")) {
      const h = line.match(/^##\s+(.+?)\s*$/);
      if (h) {
        if (categories.some((c) => c.name === h[1])) err(categoriesFile, `duplicate category "${h[1]}"`);
        cat = { name: h[1], hint: "" };
        categories.push(cat);
      } else if (!line.trim()) {
        continue;
      } else if (!cat || line.startsWith("#")) {
        err(categoriesFile, `expected a "## <category name>" heading, got: ${line.slice(0, 60)}`);
      } else {
        cat.hint += (cat.hint ? " " : "") + line.trim();
      }
    }
    for (const c of categories) {
      if (!c.hint) err(categoriesFile, `category "${c.name}" has no hint text`);
      else if (hasMarkdown(c.hint)) err(categoriesFile, `category "${c.name}": the hint is shown as plain text, so Markdown would appear literally`);
    }
  }
  categoryNames = new Set(categories.map((c) => c.name));

  // ---------- Lessons ----------
  // content/lessons/cwe-<id>-<slug>/lesson.md   weakness text + quiz ("# CWE-<id>" section)
  // content/lessons/cwe-<id>-<slug>/<lang>.md   code example for one language ("# CWE-<id>" section)

  const lessonsDir = LESSONS;
  const cwes = [];
  const folderOf = new Map();
  for (const dirName of list(lessonsDir)) {
    const dir = path.join(lessonsDir, dirName);
    if (!fs.statSync(dir).isDirectory()) { err(dir, "unexpected file (each lesson is a folder named cwe-<id>-<slug>)"); continue; }
    const m = dirName.match(/^cwe-([1-9]\d*)(-[a-z0-9]+)*$/);
    if (!m) { err(dir, `folder name must be cwe-<id>-<slug> in lowercase, e.g. cwe-89-sql-injection`); continue; }
    const id = m[1];
    if (folderOf.has(id)) { err(dir, `CWE-${id} already has a lesson folder: ${folderOf.get(id)}`); continue; }
    folderOf.set(id, dirName);
    const lessonFile = path.join(dir, "lesson.md");
    if (!fs.existsSync(lessonFile)) { err(dir, "missing lesson.md (the weakness text and quiz)"); continue; }
    const s = parseOne(lessonFile, id);
    if (!s) continue;
    checkSources(lessonFile, id);
    cwes.push(buildCwe(s, lessonFile));
    for (const entry of list(dir)) {
      if (entry === "lesson.md") continue;
      const file = path.join(dir, entry);
      const lang = entry.endsWith(".md") && langById.get(entry.slice(0, -3));
      if (!lang) { err(file, `unexpected file; examples are named after a language in content/languages/ (${[...langById.keys()].join(", ")})`); continue; }
      const ex = parseOne(file, id);
      const built = ex && buildExample(ex, file, lang.id);
      // "limited" examples show the language's memoryNote; without one the box would be empty.
      if (built && built.applicability === "limited" && !lang.memoryNote) {
        err(file, `CWE-${id}: applicability is "limited" but content/languages/${lang.id}.md has no memoryNote to show`);
      }
      if (built) lang.examples[id] = built;
    }
  }
  cwes.sort((a, b) => a.order - b.order);

  const orders = new Map();
  for (const c of cwes) {
    if (orders.has(c.order)) err(path.join(lessonsDir, folderOf.get(c.id)), `CWE-${c.id} and CWE-${orders.get(c.order)} share order ${c.order}`);
    orders.set(c.order, c.id);
  }
  // Cards, tabs, the pager and the progress table identify lessons by these titles.
  for (const key of ["short", "name"]) {
    const seen = new Map();
    for (const c of cwes) {
      if (!c[key]) continue;
      if (seen.has(c[key])) err(path.join(lessonsDir, folderOf.get(c.id), "lesson.md"), `CWE-${c.id} has the same "${key}" as CWE-${seen.get(c[key])}: ${c[key]}`);
      else seen.set(c[key], c.id);
    }
  }
  // Missing examples are expected while a language is being filled in, so list them
  // as one line per language (or one per file with --verbose) to keep other warnings visible.
  for (const l of languages) {
    const missing = cwes.filter((c) => !l.examples[c.id]);
    if (!missing.length) continue;
    if (verbose) for (const c of missing) warn(`${l.id}: no example yet for CWE-${c.id} (content/lessons/${folderOf.get(c.id)}/${l.id}.md)`);
    else warn(`${l.id}: no example yet for ${missing.length} of ${cwes.length} lessons (${missing.map((c) => `CWE-${c.id}`).join(", ")}); add content/lessons/<lesson>/${l.id}.md, or run with --verbose for the paths`);
  }
  languages.sort((a, b) => a.order - b.order || a.name.localeCompare(b.name));
  for (const c of categories) {
    if (!cwes.some((x) => x.category === c.name)) warn(`category "${c.name}" in content/categories.md is not used by any lesson`);
  }
  // A lab no lesson names is never shown (and never exercised by scripts/smoke.mjs).
  for (const id of PLAYGROUNDS || []) {
    if (!cwes.some((x) => x.playground === id)) warn(`payload lab "${id}" in assets/js/playgrounds.js is not used by any lesson; set playground: ${id} in a lesson.md`);
  }

  return { cwes, categories, languages, errors, warnings };
}
