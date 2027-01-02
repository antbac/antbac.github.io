#!/usr/bin/env node
// Render smoke test: serves the repository root and opens every page of the site in a
// headless browser, failing on any page error or on a lesson that doesn't render.
// The site and scripts/build.mjs need no dependencies, but this needs Playwright. CI runs it in
// .github/workflows/check.yml with a pinned version; that file is the one place the version is set,
// and this script warns when the installed copy differs:
//
//   npm install --no-save --no-package-lock playwright@1.63.0 && npx playwright install chromium   (once)
//   node scripts/build.mjs && node scripts/smoke.mjs
//
// It checks: home, progress and about pages; every lesson in every language that has an
// example (code lines, quiz and payload lab are present, picking the marked lines solves the
// exercise and shows the fix, and the right quiz answers give a full score); that an
// exercise's hint, reveal, code view and retry buttons, the quiz, the pager links and the
// progress table (and its reset) work on one lesson; and that the
// home page category filter, search and language picker, the lesson language tabs, every preset
// of every payload lab and the theme toggle respond. Nothing is written to the repository.

import path from "node:path";
import { createRequire } from "node:module";
import { pinnedPlaywright } from "./lib/project.mjs";
import { startServer } from "./lib/server.mjs";

// The Playwright version CI installs, read from the workflow so it is only written down once.
const PINNED = pinnedPlaywright();
const INSTALL = `npm install --no-save --no-package-lock playwright${PINNED ? `@${PINNED}` : ""} && npx playwright install chromium`;

let chromium;
try {
  // Resolve from the current directory first, then globally installed copies.
  const req = createRequire(path.join(process.cwd(), "noop.js"));
  ({ chromium } = req("playwright"));
  const installed = req("playwright/package.json").version;
  if (PINNED && installed !== PINNED) {
    console.warn(`warning: Playwright ${installed} is installed but CI uses ${PINNED}; results may differ. To match CI: ${INSTALL}`);
  }
} catch {
  console.error(`error: Playwright is not installed. Run "${INSTALL}" first.`);
  process.exit(2);
}

// Serve the repository root (scripts/lib/server.mjs, the same server as scripts/serve.mjs).
const { server, url: base } = await startServer();

const failures = [];
const fail = (where, msg) => failures.push(`${where}: ${msg}`);

const browser = await chromium.launch();
const page = await browser.newPage();
page.setDefaultTimeout(10000); // everything is local, so a missing element should fail soon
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
    // Solve the exercise and the quiz, clicking inside the page: over 350 pages, one round trip
    // each keeps this fast. Real mouse and keyboard input is tested on one lesson below.
    const problems = await page.evaluate(({ vulnerable, secure, quiz }) => {
      const app = document.getElementById("app");
      const found = [];
      const marked = (sel) => [...app.querySelectorAll(`[data-solution] ${sel} .line`)].flatMap((el, i) => (el.matches(".bad, .good") ? [i + 1] : [])).join();
      for (const n of vulnerable) app.querySelector(`[data-line="${n}"]`).click();
      app.querySelector("[data-check]").click();
      if (!app.querySelector("[data-feedback]").textContent.startsWith("Correct")) found.push("picking the marked lines did not solve the exercise");
      if (marked(".pane-vuln") !== vulnerable.join()) found.push("the solution does not highlight the vulnerable lines");
      if (marked(".pane-secure") !== secure.join()) found.push("the solution does not highlight the fixed lines");
      quiz.forEach((answer, qi) => app.querySelector(`[data-q="${qi}"] [data-opt="${answer}"]`).click());
      if (!app.querySelector("[data-quiz-score]").textContent.includes(`${quiz.length}/${quiz.length}`)) found.push("the right quiz answers did not give a full score");
      return found;
    }, { vulnerable: ex.vulnerable.lines, secure: ex.secure.lines, quiz: c.quiz.map((q) => q.answer) });
    for (const p of problems) fail(current, p);
  }
}

// Interactions on the first lesson in the first language that has it
const c0 = C.cwes[0];
const l0 = C.languages.find((l) => l.examples[c0.id]);
await page.evaluate(() => localStorage.clear());
await page.reload(); // app.js also keeps the progress in memory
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

// The other exercise controls: hint, reveal, code views, try again, retry quiz, and a line picked by
// keyboard. The hint must be the lesson's category hint, which comes from content/categories.md.
await page.evaluate(() => localStorage.clear());
await page.reload();
await visit(`#/cwe/${c0.id}/${l0.id}`);
await page.click("[data-hint]");
const hint = C.categories.find((x) => x.name === c0.category).hint;
if ((await page.locator("[data-feedback]").textContent()) !== `Hint: ${hint}`) fail(current, "the hint is not the category's hint");
await page.click("[data-reveal]");
if (!(await page.locator("[data-solution]:not([hidden]) .pane-secure").count())) fail(current, '"Show me" did not show the fix');
for (const [view, hidden] of [["vuln", ".pane-secure"], ["secure", ".pane-vuln"]]) {
  await page.click(`[data-view="${view}"]`);
  if (await page.locator(hidden).isVisible()) fail(current, `code view "${view}" still shows ${hidden}`);
}
await page.click("[data-retry]");
await page.locator('[data-line="1"]').press("Enter");
if ((await page.locator('[data-line="1"]').getAttribute("aria-pressed")) !== "true") fail(current, "a line can't be picked with the keyboard after \"Try again\"");
for (let qi = 0; qi < c0.quiz.length; qi++) await page.click(`[data-q="${qi}"] [data-opt="${c0.quiz[qi].answer ? 0 : 1}"]`);
await page.click("[data-quiz-retry]");
if (await page.locator(".opt:disabled").count()) fail(current, "retrying the quiz did not enable its options again");
await visit("#/progress");
if (!(await page.locator("td .m-cell.m-revealed").count())) fail(current, "revealed exercise not shown in progress");
await page.click("[data-reset]");
await page.click("[data-reset]"); // asks for confirmation first
if (await page.locator("td .m-cell.m-revealed").count()) fail(current, "resetting did not clear the progress");

// Home page navigation: category filter, search, language picker
await visit("#/");
const cat = C.categories.find((x) => C.cwes.some((c) => c.category === x.name)).name;
await page.click(`[data-cat="${cat}"]`);
const inCat = C.cwes.filter((c) => c.category === cat).length;
if ((await page.locator(".grid .card").count()) !== inCat) fail(current, `category filter "${cat}" should show ${inCat} cards`);
await page.click('[data-cat="All"]');
await page.fill("[data-search]", `cwe-${c0.id}`);
if (!(await page.locator(`.grid .card[href^="#/cwe/${c0.id}/"]`).count())) fail(current, `search for cwe-${c0.id} did not find it`);
await page.fill("[data-search]", "");
const lastLang = C.languages[C.languages.length - 1];
await page.click(`[data-set-lang="${lastLang.id}"]`);
if (!(await page.locator(`.grid .card[href$="/${lastLang.id}"]`).count())) fail(current, `language picker did not switch cards to ${lastLang.id}`);

// Lesson page: switching language with the tabs, and the payload lab
const cLab = C.cwes.find((c) => c.playground);
const labLangs = C.languages.filter((l) => l.examples[cLab?.id]);
if (cLab && labLangs.length > 1) {
  await visit(`#/cwe/${cLab.id}/${labLangs[0].id}`);
  await page.click(`.lang-tabs a[href="#/cwe/${cLab.id}/${labLangs[1].id}"]`);
  try { await page.waitForSelector(`.lang-tab.on[href$="/${labLangs[1].id}"]`, { timeout: 5000 }); }
  catch { fail(current, "language tab did not switch the example"); }
  current = `#/cwe/${cLab.id}/${labLangs[1].id}`;
  await page.locator("[data-preset]").first().click();
  if (!(await page.locator("[data-lab-vv]").innerText()).trim()) fail(current, "payload lab shows no verdict after picking a preset");
}

// Every payload lab that a lesson uses: each preset fills both panes and both verdicts. A lab's
// run() is only called when a learner types or picks a preset, so an exception or empty result
// for one input (caught by the pageerror listener above) would otherwise go unnoticed.
for (const id of new Set(C.cwes.map((c) => c.playground).filter(Boolean))) {
  const c = C.cwes.find((x) => x.playground === id);
  const l = C.languages.find((x) => x.examples[c.id]);
  if (!l) continue;
  await visit(`#/cwe/${c.id}/${l.id}`);
  const presets = page.locator("[data-lab] [data-preset]");
  const n = await presets.count();
  if (!n) fail(current, `payload lab "${id}" has no presets`);
  for (let i = 0; i < n; i++) {
    const preset = await presets.nth(i).getAttribute("data-preset");
    await presets.nth(i).click();
    for (const sel of ["[data-lab-vuln]", "[data-lab-sec]", "[data-lab-vv]", "[data-lab-sv]"]) {
      if (!(await page.locator(`[data-lab] ${sel}`).innerText()).trim()) fail(current, `payload lab "${id}": ${sel} is empty for preset ${JSON.stringify(preset)}`);
    }
  }
}

// Theme toggle
const theme = await page.evaluate(() => document.documentElement.dataset.theme);
await page.click("#theme-toggle");
if ((await page.evaluate(() => document.documentElement.dataset.theme)) === theme) fail(current, "theme toggle did not change the theme");

await browser.close();
server.close();

if (failures.length) {
  for (const f of failures) console.error("error:", f);
  console.error(`\n${failures.length} problem(s) found.`);
  process.exit(1);
}
console.log(`OK: 3 pages and ${pages} lesson pages rendered without errors, each with its exercise and quiz solved; exercise (hint, reveal, views, retry), quiz, pager, progress, filters, language switching, payload labs (every preset) and theme toggle work.`);
