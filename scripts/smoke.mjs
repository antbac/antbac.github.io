#!/usr/bin/env node
// Render smoke test: serves the repository root and opens every page of the site in a
// headless browser, failing on any page error or on a lesson that doesn't render.
// Optional — the site and scripts/build.mjs need no dependencies, but this needs Playwright:
//
//   npm install --no-save playwright && npx playwright install chromium   (once)
//   node scripts/build.mjs && node scripts/smoke.mjs
//
// It checks: home, progress and about pages; every lesson in every language that has an
// example (code lines, marked lines, quiz and payload lab are present); and, on one lesson,
// that "Show me", the quiz and the pager links work. Nothing is written to the repository.

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

let chromium;
try {
  // Resolve from the current directory first, then globally installed copies.
  ({ chromium } = createRequire(path.join(process.cwd(), "noop.js"))("playwright"));
} catch {
  console.error('error: Playwright is not installed. Run "npm install --no-save playwright && npx playwright install chromium" first.');
  process.exit(2);
}

// Minimal static file server for the repository root.
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" };
const server = http.createServer((req, res) => {
  const rel = decodeURIComponent(new URL(req.url, "http://x").pathname).replace(/^\/+/, "") || "index.html";
  const file = path.join(ROOT, rel);
  if (!file.startsWith(ROOT + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream" });
  fs.createReadStream(file).pipe(res);
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${server.address().port}/`;

const failures = [];
const fail = (where, msg) => failures.push(`${where}: ${msg}`);

const browser = await chromium.launch();
const page = await browser.newPage();
let current = "load";
page.on("pageerror", (e) => fail(current, `page error: ${e.message}`));
page.on("console", (m) => { if (m.type() === "error") fail(current, `console error: ${m.text()}`); });
page.on("requestfailed", (r) => fail(current, `request failed: ${r.url()}`));
page.on("response", (r) => { if (r.status() >= 400) fail(current, `HTTP ${r.status()} for ${r.url()}`); });

async function visit(hash) {
  current = hash;
  await page.goto(base + hash);
  await page.waitForFunction(() => document.getElementById("app").children.length > 0);
}

await page.goto(base);
const C = await page.evaluate(() => window.SCA_CONTENT);
if (!C) { console.error("error: window.SCA_CONTENT is missing; run node scripts/build.mjs"); process.exit(1); }

// Top-level pages
await visit("#/");
if ((await page.locator(".grid .card").count()) !== C.cwes.length) fail(current, "not every lesson has a card");
await visit("#/progress");
if ((await page.locator("table.matrix tbody tr").count()) !== C.cwes.length) fail(current, "progress table is missing rows");
await visit("#/about");
if (!(await page.locator("h1").count())) fail(current, "about page did not render");

// Every lesson in every language with an example
let pages = 0;
for (const c of C.cwes) {
  for (const l of C.languages) {
    const ex = l.examples[c.id];
    if (!ex) continue;
    await visit(`#/cwe/${c.id}/${l.id}`);
    pages++;
    const lines = await page.locator("[data-vuln-code] .line").count();
    if (lines !== ex.vulnerable.code.split("\n").length) fail(current, `expected ${ex.vulnerable.code.split("\n").length} code lines, got ${lines}`);
    if ((await page.locator("fieldset.q").count()) !== c.quiz.length) fail(current, "quiz questions missing");
    if ((await page.locator(".checklist li").count()) !== c.prevention.length) fail(current, "prevention items missing");
    if (c.playground && !(await page.locator("[data-lab] [data-lab-input]").count())) fail(current, `payload lab "${c.playground}" did not render`);
  }
}

// Interactions on the first lesson in the first language that has it
const c0 = C.cwes[0];
const l0 = C.languages.find((l) => l.examples[c0.id]);
await page.evaluate(() => localStorage.clear());
await visit(`#/cwe/${c0.id}/${l0.id}`);
const ex0 = l0.examples[c0.id];
await page.click(`[data-line="${ex0.vulnerable.lines[0]}"]`);
await page.click("[data-check]");
if (!(await page.locator("[data-solution]:not([hidden]) .pane-secure").count())) fail(current, "solving the exercise did not show the fix");
for (let qi = 0; qi < c0.quiz.length; qi++) await page.click(`[data-q="${qi}"] [data-opt="${c0.quiz[qi].answer}"]`);
if (!/\d+\/\d+/.test(await page.locator("[data-quiz-score]").innerText())) fail(current, "quiz score not shown after answering");
await page.click(".pager .btn-primary");
await page.waitForFunction((id) => !location.hash.startsWith(`#/cwe/${id}/`), c0.id);
if (!(await page.locator("h1").count())) fail(current, "pager link did not render the next page");
await visit("#/progress");
if (!(await page.locator(".m-cell.m-solved").count())) fail(current, "solved exercise not shown in progress");

await browser.close();
server.close();

if (failures.length) {
  for (const f of failures) console.error("error:", f);
  console.error(`\n${failures.length} problem(s) found.`);
  process.exit(1);
}
console.log(`OK: 3 pages and ${pages} lesson pages rendered without errors; exercise, quiz, pager and progress work.`);
