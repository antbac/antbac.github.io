#!/usr/bin/env node
// Builds assets/data/content.js from the Markdown files in /content.
// No dependencies — run with:
//
//   node scripts/build.mjs           validate content and (re)write assets/data/content.js
//   node scripts/build.mjs --check   validate only; fail if content.js is out of date (used in CI)
//
//   content/cwes.md                  -> weakness reference + quizzes
//   content/examples/<lang>.md       -> one language (front matter + "# CWE-<id>" sections)
//   content/examples/<lang>/*.md     -> optional extra sections for that language
//
// Exit code 1 on errors (malformed content), warnings for gaps (missing examples).
// The "generated" date in the output only changes when the content itself changes,
// so rebuilding unchanged content leaves content.js byte-for-byte identical.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CONTENT = path.join(ROOT, "content");
const OUT = path.join(ROOT, "assets", "data", "content.js");
const CHECK = process.argv.includes("--check");

// Allowed values, kept in one place. See CONTRIBUTING.md for what each field means.
const CWE_META = ["rank", "name", "short", "category", "score", "kev", "lastYear", "playground", "extra"];
const CWE_SECTIONS = ["summary", "impact", "prevention", "quiz"];
const EXAMPLE_META = ["applicability", "context"];
const EXAMPLE_SECTIONS = ["vulnerable", "secure", "why", "fix"];
const APPLICABILITY = ["native", "limited"];
const LANGUAGE_META = ["id", "name", "ext", "order", "frameworks", "memoryNote"];

// Names defined in the front-end, read from the JS so they never drift out of sync.
// If the pattern stops matching, the check is skipped (warning) rather than failing the build.
function jsKeys(rel, pattern, pick) {
  const m = fs.readFileSync(path.join(ROOT, rel), "utf8").match(pattern);
  if (!m) { warn(`could not read names from ${rel}; skipping that check`); return null; }
  return new Set(pick(m));
}

const errors = [];
const warnings = [];
const err = (file, msg) => errors.push(`${path.relative(ROOT, file)}: ${msg}`);
const warn = (msg) => warnings.push(msg);

const PLAYGROUNDS = jsKeys("assets/js/playgrounds.js", /window\.SCAPlaygrounds\s*=\s*\{([^}]*)\}/,
  (m) => m[1].split(",").map((p) => p.split(":")[0].trim()).filter(Boolean));
const HIGHLIGHT_LANGS = jsKeys("assets/js/highlight.js", /const KW = \{([\s\S]*?)\n\s*\};/,
  (m) => [...m[1].matchAll(/^\s*([\w#+-]+):/gm)].map((x) => x[1]));
const HINT_CATEGORIES = jsKeys("assets/js/app.js", /const HINTS = \{([\s\S]*?)\n\s*\};/,
  (m) => [...m[1].matchAll(/^\s*"([^"]+)":/gm)].map((x) => x[1]));

const read = (file) => fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n").replace(/<!--[\s\S]*?-->/g, "");

function parseFrontMatter(text) {
  const m = text.match(/^\s*---\n([\s\S]*?)\n---\n/);
  if (!m) return { meta: null, body: text };
  return { meta: parseKeyValues(m[1].split("\n")), body: text.slice(m[0].length) };
}

function parseKeyValues(lines) {
  const out = {};
  for (const line of lines) {
    const m = line.match(/^([A-Za-z][\w-]*):\s*(.*)$/);
    if (m) out[m[1]] = m[2].trim();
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
      if (line.trim() && !line.startsWith("#")) err(file, `text outside a "# CWE-" section: ${line.slice(0, 60)}`);
      continue;
    }
    const h2 = !inFence && line.match(/^##\s+(.+?)\s*$/);
    if (h2) {
      sub = h2[1].toLowerCase();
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
    meta: parseKeyValues(s.metaLines),
    subs: Object.fromEntries(Object.entries(s.subs).map(([k, v]) => [k, v.join("\n").trim()])),
  }));
}

function extractCode(text, marker, file, where) {
  const m = text.match(/```([\w#+-]*)\n([\s\S]*?)\n```/);
  if (!m) {
    err(file, `${where}: missing code block`);
    return null;
  }
  const lines = [];
  const marked = [];
  for (const raw of m[2].split("\n")) {
    if (raw.startsWith(marker + " ") || raw === marker) {
      marked.push(lines.length + 1);
      lines.push(raw.slice(marker.length + 1));
    } else {
      lines.push(raw);
    }
  }
  return { lang: m[1], code: lines.join("\n"), marked };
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
}

function checkNumber(file, what, key, value, { integer = false } = {}) {
  if (value === undefined || value === "") return;
  const n = Number(value);
  if (!Number.isFinite(n) || (integer && !Number.isInteger(n))) err(file, `${what}: "${key}" must be a${integer ? "n integer" : " number"}, got "${value}"`);
}

function parseBullets(text) {
  return text.split("\n").filter((l) => /^\s*-\s+/.test(l)).map((l) => l.replace(/^\s*-\s+/, "").trim());
}

function parseQuiz(text, file, id) {
  const questions = [];
  let q = null;
  for (const line of text.split("\n")) {
    if (line.startsWith("Q:")) {
      q = { q: line.slice(2).trim(), options: [], answer: -1, explain: "" };
      questions.push(q);
    } else if (q && /^- \[( |x)\] /.test(line)) {
      if (line[3] === "x") q.answer = q.options.length;
      q.options.push(line.slice(6).trim());
    } else if (q && line.startsWith(">")) {
      q.explain += (q.explain ? " " : "") + line.slice(1).trim();
    }
  }
  for (const item of questions) {
    if (item.answer < 0) err(file, `CWE-${id} quiz "${item.q}" has no correct answer marked`);
    if (item.options.length < 2) err(file, `CWE-${id} quiz "${item.q}" needs at least 2 options`);
  }
  return questions;
}

// ---------- CWEs ----------
const cweFile = path.join(CONTENT, "cwes.md");
const cwes = parseSections(read(cweFile), cweFile).map((s) => {
  const what = `CWE-${s.id}`;
  checkKeys(s, CWE_META, CWE_SECTIONS, what);
  const need = ["rank", "name", "short", "category"];
  for (const k of need) if (!s.meta[k]) err(cweFile, `CWE-${s.id} missing "${k}"`);
  for (const k of CWE_SECTIONS) {
    if (!s.subs[k]) err(cweFile, `CWE-${s.id} missing "## ${k}" section`);
  }
  checkNumber(cweFile, what, "rank", s.meta.rank, { integer: true });
  checkNumber(cweFile, what, "score", s.meta.score);
  checkNumber(cweFile, what, "kev", s.meta.kev, { integer: true });
  if (s.meta.extra && !["true", "false"].includes(s.meta.extra)) err(cweFile, `${what}: "extra" must be true or false`);
  if (s.meta.extra === "true" && Number(s.meta.rank) <= 25) err(cweFile, `${what}: extra lessons need a rank above 25 so they sort after the Top 25`);
  if (s.meta.playground && PLAYGROUNDS && !PLAYGROUNDS.has(s.meta.playground)) {
    err(cweFile, `${what}: unknown playground "${s.meta.playground}" (defined in assets/js/playgrounds.js: ${[...PLAYGROUNDS].join(", ")})`);
  }
  if (s.meta.category && HINT_CATEGORIES && !HINT_CATEGORIES.has(s.meta.category)) {
    warn(`${what}: category "${s.meta.category}" has no hint in HINTS (assets/js/app.js); a generic hint is shown`);
  }
  return {
    id: s.id,
    rank: Number(s.meta.rank),
    extra: s.meta.extra === "true",
    score: s.meta.score ? Number(s.meta.score) : null,
    kev: s.meta.kev ? Number(s.meta.kev) : null,
    lastYear: s.meta.lastYear || null,
    name: s.meta.name,
    short: s.meta.short,
    category: s.meta.category,
    playground: s.meta.playground || null,
    summary: s.subs.summary || "",
    impact: s.subs.impact || "",
    prevention: parseBullets(s.subs.prevention || ""),
    quiz: parseQuiz(s.subs.quiz || "", cweFile, s.id),
  };
}).sort((a, b) => a.rank - b.rank);

const cweIds = new Set(cwes.map((c) => c.id));
if (cweIds.size !== cwes.length) {
  const seen = new Set();
  for (const c of cwes) { if (seen.has(c.id)) err(cweFile, `duplicate section "# CWE-${c.id}"`); seen.add(c.id); }
}
const ranks = new Map();
for (const c of cwes) {
  if (ranks.has(c.rank)) err(cweFile, `CWE-${c.id} and CWE-${ranks.get(c.rank)} share rank ${c.rank}`);
  ranks.set(c.rank, c.id);
}

// ---------- Languages ----------
const exDir = path.join(CONTENT, "examples");
const languages = [];
for (const entry of fs.readdirSync(exDir).sort()) {
  const file = path.join(exDir, entry);
  if (!entry.endsWith(".md")) continue;
  const { meta, body } = parseFrontMatter(read(file));
  if (!meta || !meta.id || !meta.name) {
    err(file, "language file needs front matter with at least id and name");
    continue;
  }
  for (const k of Object.keys(meta)) {
    if (!LANGUAGE_META.includes(k)) err(file, `unknown front matter field "${k}" (allowed: ${LANGUAGE_META.join(", ")})`);
  }
  checkNumber(file, "front matter", "order", meta.order);
  if (languages.some((l) => l.id === meta.id)) err(file, `duplicate language id "${meta.id}"`);
  if (HIGHLIGHT_LANGS && !HIGHLIGHT_LANGS.has(meta.id)) {
    warn(`${meta.id}: no keyword list in assets/js/highlight.js; code is shown without keyword highlighting`);
  }
  const sectionSources = [[file, body]];
  const extraDir = path.join(exDir, meta.id);
  if (fs.existsSync(extraDir)) {
    for (const extra of fs.readdirSync(extraDir).sort()) {
      if (extra.endsWith(".md")) sectionSources.push([path.join(extraDir, extra), read(path.join(extraDir, extra))]);
    }
  }
  const examples = {};
  for (const [src, text] of sectionSources) {
    for (const s of parseSections(text, src)) {
      if (!cweIds.has(s.id)) warn(`${meta.id}: CWE-${s.id} has an example but no entry in cwes.md (it will be ignored)`);
      if (examples[s.id]) err(src, `duplicate example for CWE-${s.id}`);
      checkKeys(s, EXAMPLE_META, EXAMPLE_SECTIONS, `CWE-${s.id}`);
      if (s.meta.applicability && !APPLICABILITY.includes(s.meta.applicability)) {
        err(src, `CWE-${s.id}: applicability must be one of ${APPLICABILITY.join(", ")}, got "${s.meta.applicability}"`);
      }
      const vuln = s.subs.vulnerable && extractCode(s.subs.vulnerable, ">>>", src, `CWE-${s.id} Vulnerable`);
      const secure = s.subs.secure && extractCode(s.subs.secure, "+++", src, `CWE-${s.id} Secure`);
      if (!vuln || !secure) { err(src, `CWE-${s.id} needs "## Vulnerable" and "## Secure" code blocks`); continue; }
      if (!vuln.marked.length) err(src, `CWE-${s.id}: no vulnerable line marked with ">>> "`);
      if (!secure.marked.length) warn(`${meta.id}: CWE-${s.id} secure code has no "+++ " highlighted lines`);
      if (!s.subs.why) err(src, `CWE-${s.id}: missing "## Why"`);
      if (!s.subs.fix) err(src, `CWE-${s.id}: missing "## Fix"`);
      examples[s.id] = {
        applicability: s.meta.applicability || "native",
        context: s.meta.context || "",
        vulnerable: { code: vuln.code, lines: vuln.marked },
        secure: { code: secure.code, lines: secure.marked },
        why: s.subs.why || "",
        fix: s.subs.fix || "",
      };
    }
  }
  for (const id of cweIds) if (!examples[id]) warn(`${meta.id}: no example yet for CWE-${id}`);
  languages.push({
    id: meta.id,
    name: meta.name,
    ext: meta.ext || meta.id,
    order: Number(meta.order || 99),
    frameworks: meta.frameworks || "",
    memoryNote: meta.memoryNote || "",
    examples,
  });
}
languages.sort((a, b) => a.order - b.order || a.name.localeCompare(b.name));

for (const w of warnings) console.warn("warning:", w);
if (errors.length) {
  for (const e of errors) console.error("error:", e);
  console.error(`\n${errors.length} error(s) — content.js not written.`);
  process.exit(1);
}

const HEADER = "// GENERATED by scripts/build.mjs from /content — do not edit by hand.\nwindow.SCA_CONTENT = ";
const render = (generated) => HEADER + JSON.stringify({
  generated,
  list: { name: "2025 CWE Top 25 Most Dangerous Software Weaknesses", url: "https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html" },
  cwes,
  languages,
}) + ";\n";

// Keep the previous "generated" date if nothing else changed, so rebuilds are reproducible.
const previous = fs.existsSync(OUT) ? fs.readFileSync(OUT, "utf8") : "";
const prevDate = (previous.match(/"generated":"([^"]*)"/) || [])[1];
const today = new Date().toISOString().slice(0, 10);
const output = prevDate && render(prevDate) === previous ? previous : render(today);
const total = languages.reduce((n, l) => n + Object.keys(l.examples).length, 0);
const summary = `${cwes.length} weaknesses, ${languages.length} languages, ${total} examples`;
const rel = path.relative(ROOT, OUT);

if (CHECK) {
  if (output !== previous) {
    console.error(`error: ${rel} is out of date (or was edited by hand). Run "node scripts/build.mjs" and commit the result.`);
    process.exit(1);
  }
  console.log(`OK: content is valid and ${rel} is up to date (${summary}).`);
} else {
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  if (output !== previous) fs.writeFileSync(OUT, output);
  console.log(`${output === previous ? "Unchanged" : "Built"} ${rel}: ${summary}.`);
}
