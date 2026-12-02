#!/usr/bin/env node
// Builds assets/data/content.js from the Markdown files in /content.
// No dependencies — run with:  node scripts/build.mjs
//
//   content/cwes.md                  -> weakness reference + quizzes
//   content/examples/<lang>.md       -> one language (front matter + "# CWE-<id>" sections)
//   content/examples/<lang>/*.md     -> optional extra sections for that language
//
// Exit code 1 on errors (malformed content), warnings for gaps (missing examples).

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CONTENT = path.join(ROOT, "content");
const OUT = path.join(ROOT, "assets", "data", "content.js");

const errors = [];
const warnings = [];
const err = (file, msg) => errors.push(`${path.relative(ROOT, file)}: ${msg}`);
const warn = (msg) => warnings.push(msg);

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
  return sections.map((s) => ({
    id: s.id,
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
  const need = ["rank", "name", "short", "category"];
  for (const k of need) if (!s.meta[k]) err(cweFile, `CWE-${s.id} missing "${k}"`);
  for (const k of ["summary", "impact", "prevention", "quiz"]) {
    if (!s.subs[k]) err(cweFile, `CWE-${s.id} missing "## ${k}" section`);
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

const data = {
  generated: new Date().toISOString().slice(0, 10),
  list: { name: "2025 CWE Top 25 Most Dangerous Software Weaknesses", url: "https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html" },
  cwes,
  languages,
};
fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, "// GENERATED by scripts/build.mjs from /content — do not edit by hand.\nwindow.SCA_CONTENT = " + JSON.stringify(data) + ";\n");
const total = languages.reduce((n, l) => n + Object.keys(l.examples).length, 0);
console.log(`Built ${path.relative(ROOT, OUT)}: ${cwes.length} weaknesses, ${languages.length} languages, ${total} examples.`);
