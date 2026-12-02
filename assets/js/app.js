// Secure Coding Academy — single-page app (hash routing, works on GitHub Pages and from file://).
(function () {
  "use strict";

  const C = window.SCA_CONTENT;
  const H = window.SCAHighlight;
  const PG = window.SCAPlaygrounds;
  const app = document.getElementById("app");
  const esc = H.escapeHtml;

  const CWE_BY_ID = Object.fromEntries(C.cwes.map((c) => [c.id, c]));
  const LANG_BY_ID = Object.fromEntries(C.languages.map((l) => [l.id, l]));
  const CATEGORIES = [...new Set(C.cwes.map((c) => c.category))];

  const HINTS = {
    "Injection": "Follow the user input. Where does it get glued into something another interpreter parses (HTML, SQL, a shell, code)?",
    "Access Control": "Ask: who is allowed to do this? Now find where the code checks that — or trusts something it shouldn't.",
    "Memory Safety": "Look for a write, read, copy or free whose size, index or lifetime isn't proven safe.",
    "Web & Requests": "Think about what an attacker's website or URL could make this server or browser do on their behalf.",
    "Files & Data": "Find where untrusted data decides a file, a type, or what gets constructed.",
    "Credentials & Secrets": "Look for a password, key or token that lives in the code itself. Who else can read this file, this repo, or this binary?",
    "Info & Resources": "What gets sent back to the client — or how much does the server do — that nobody bounded?",
  };

  // Top 25 entries show their rank; extra lessons beyond the list are labelled "Extra".
  const rankLabel = (c) => (c.extra ? "Extra" : "#" + c.rank);

  // ---------- storage (wrapped: storage can be unavailable) ----------
  const store = {
    get(key, fallback) {
      try { const v = localStorage.getItem("sca.v1." + key); return v === null ? fallback : JSON.parse(v); }
      catch { return fallback; }
    },
    set(key, value) {
      try { localStorage.setItem("sca.v1." + key, JSON.stringify(value)); } catch { /* ignore */ }
    },
  };
  let progress = store.get("progress", { spotted: {}, quiz: {} });
  const saveProgress = () => store.set("progress", progress);
  const prefLang = () => (LANG_BY_ID[store.get("lang", "")] ? store.get("lang") : C.languages[0].id);

  const spotState = (cweId, langId) => progress.spotted[`${cweId}/${langId}`] || null;
  const quizState = (cweId) => progress.quiz[cweId] || null;

  function cweProgress(cweId) {
    const langs = C.languages.filter((l) => l.examples[cweId]);
    const solved = langs.filter((l) => spotState(cweId, l.id)).length;
    return { solved, total: langs.length, quiz: quizState(cweId) };
  }

  function totals() {
    let done = 0, all = 0;
    for (const c of C.cwes) for (const l of C.languages) if (l.examples[c.id]) { all++; if (spotState(c.id, l.id)) done++; }
    const quizzes = C.cwes.filter((c) => { const q = quizState(c.id); return q && q.correct === q.total; }).length;
    return { done, all, quizzes };
  }

  // ---------- tiny inline markdown ----------
  function inline(text) {
    let s = esc(text);
    s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.split(/(<code>.*?<\/code>)/).map((part, i) => i % 2 ? part
      : part.replace(/(^|[^*\w])\*([^*\s](?:[^*]*[^*\s])?)\*(?![*\w])/g, "$1<em>$2</em>")).join("");
    s = s.replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
    return s;
  }
  const paras = (text) => text.split(/\n{2,}/).map((p) => `<p>${inline(p.replace(/\n/g, " "))}</p>`).join("");

  // ---------- routing ----------
  function parseRoute() {
    const parts = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
    if (parts[0] === "cwe" && CWE_BY_ID[parts[1]]) {
      const lang = LANG_BY_ID[parts[2]] ? parts[2] : prefLang();
      return { page: "cwe", id: parts[1], lang };
    }
    if (parts[0] === "about") return { page: "about" };
    if (parts[0] === "progress") return { page: "progress" };
    return { page: "home" };
  }

  function render() {
    const r = parseRoute();
    document.querySelectorAll(".nav a").forEach((a) => a.classList.toggle("active", a.dataset.page === r.page));
    if (r.page === "cwe") renderCwe(r.id, r.lang);
    else if (r.page === "about") renderAbout();
    else if (r.page === "progress") renderMatrix();
    else renderHome();
    app.focus({ preventScroll: true });
  }

  // ---------- home ----------
  let homeFilter = { category: "All", query: "" };

  function nextUp(lang) {
    for (const c of C.cwes) if (LANG_BY_ID[lang].examples[c.id] && !spotState(c.id, lang)) return c;
    return null;
  }

  function renderHome() {
    document.title = "Secure Coding Academy — learn the CWE Top 25 in your language";
    const lang = prefLang();
    const t = totals();
    const pct = t.all ? Math.round((t.done / t.all) * 100) : 0;
    const next = nextUp(lang);

    app.innerHTML = `
      <section class="hero">
        <div class="hero-text">
          <p class="eyebrow">${esc(C.list.name.replace("Most Dangerous Software Weaknesses", "").trim())} · ${C.languages.length} languages</p>
          <h1>Learn to <span class="hl-bad">spot</span> vulnerable code — and <span class="hl-good">fix</span> it — in the language you write.</h1>
          <p class="lede">Every weakness on MITRE's CWE Top 25, shown as real code in ${C.languages.map((l) => esc(l.name)).join(", ")}. Find the bug, see the fix, try live payloads, and test yourself.</p>
          <div class="hero-actions">
            ${next ? `<a class="btn btn-primary" href="#/cwe/${next.id}/${lang}">${t.done ? "Continue" : "Start"}: ${rankLabel(next)} ${esc(next.short)} →</a>` : `<a class="btn btn-primary" href="#/progress">All done in ${esc(LANG_BY_ID[lang].name)} — view progress</a>`}
            <a class="btn" href="#/about">How it works</a>
          </div>
        </div>
        <div class="hero-stats" aria-label="Your progress">
          <div class="stat"><span class="stat-num">${t.done}<small>/${t.all}</small></span><span class="stat-label">bugs found</span></div>
          <div class="stat"><span class="stat-num">${t.quizzes}<small>/${C.cwes.length}</small></span><span class="stat-label">quizzes aced</span></div>
          <div class="progress-bar" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100"><span style="width:${pct}%"></span></div>
        </div>
      </section>

      <section class="panel">
        <div class="toolbar">
          <div class="lang-picker" role="radiogroup" aria-label="Your language">
            <span class="toolbar-label">I write</span>
            ${C.languages.map((l) => `<button class="chip ${l.id === lang ? "chip-on" : ""}" role="radio" aria-checked="${l.id === lang}" data-set-lang="${l.id}">${esc(l.name)}</button>`).join("")}
          </div>
          <input class="search" type="search" placeholder="Search weaknesses…" value="${esc(homeFilter.query)}" aria-label="Search weaknesses" data-search>
        </div>
        <div class="cat-filter" role="radiogroup" aria-label="Filter by category">
          ${["All", ...CATEGORIES].map((c) => `<button class="chip chip-small ${homeFilter.category === c ? "chip-on" : ""}" data-cat="${esc(c)}">${esc(c)}</button>`).join("")}
        </div>
        <div class="grid" data-grid></div>
      </section>`;
    renderGrid();
  }

  function renderGrid() {
    const grid = app.querySelector("[data-grid]");
    if (!grid) return;
    const lang = prefLang();
    const q = homeFilter.query.toLowerCase();
    const items = C.cwes.filter((c) =>
      (homeFilter.category === "All" || c.category === homeFilter.category) &&
      (!q || `${c.short} ${c.name} cwe-${c.id} ${c.category}`.toLowerCase().includes(q)));
    grid.innerHTML = items.length ? items.map((c) => {
      const p = cweProgress(c.id);
      const quizDone = p.quiz && p.quiz.correct === p.quiz.total;
      return `
        <a class="card" href="#/cwe/${c.id}/${lang}">
          <div class="card-top">
            <span class="rank">${rankLabel(c)}</span>
            <span class="cwe-id">CWE-${c.id}</span>
            ${c.playground ? '<span class="tag tag-lab" title="Has an interactive payload lab">lab</span>' : ""}
          </div>
          <h3>${esc(c.short)}</h3>
          <p class="card-cat">${esc(c.category)}</p>
          <div class="card-foot">
            <span class="dots" aria-label="${p.solved} of ${p.total} languages done">
              ${C.languages.map((l) => {
                const s = spotState(c.id, l.id);
                return `<span class="dot ${s === "solved" ? "dot-solved" : s ? "dot-revealed" : ""} ${l.id === lang ? "dot-current" : ""}" title="${esc(l.name)}: ${s || "not started"}"></span>`;
              }).join("")}
            </span>
            ${quizDone ? '<span class="tag tag-good">quiz ✓</span>' : ""}
          </div>
        </a>`;
    }).join("") : `<p class="empty">No weaknesses match “${esc(homeFilter.query)}”.</p>`;
  }

  // ---------- progress matrix ----------
  function renderMatrix() {
    document.title = "Your progress — Secure Coding Academy";
    const t = totals();
    app.innerHTML = `
      <section class="panel">
        <h1>Your progress</h1>
        <p class="muted">${t.done} of ${t.all} exercises done · ${t.quizzes} of ${C.cwes.length} quizzes aced. Progress is stored only in this browser.</p>
        <div class="matrix-wrap">
          <table class="matrix">
            <thead><tr><th scope="col">Weakness</th>${C.languages.map((l) => `<th scope="col">${esc(l.name)}</th>`).join("")}<th scope="col">Quiz</th></tr></thead>
            <tbody>
              ${C.cwes.map((c) => {
                const q = quizState(c.id);
                return `<tr>
                  <th scope="row"><a href="#/cwe/${c.id}">${rankLabel(c)} ${esc(c.short)}</a></th>
                  ${C.languages.map((l) => {
                    if (!l.examples[c.id]) return `<td class="m-na">—</td>`;
                    const s = spotState(c.id, l.id);
                    return `<td><a class="m-cell ${s ? "m-" + s : ""}" href="#/cwe/${c.id}/${l.id}" aria-label="${esc(l.name)}: ${s || "not started"}">${s === "solved" ? "✓" : s ? "◐" : "·"}</a></td>`;
                  }).join("")}
                  <td class="${q && q.correct === q.total ? "m-solved-text" : ""}">${q ? `${q.correct}/${q.total}` : "·"}</td>
                </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
        <p class="legend"><span class="m-cell m-solved">✓</span> found the bug &nbsp; <span class="m-cell m-revealed">◐</span> revealed &nbsp; <span class="m-cell">·</span> not started</p>
        <button class="btn btn-danger" data-reset>Reset all progress</button>
      </section>`;
  }

  // ---------- weakness page ----------
  let page = null; // per-page interactive state

  function codeTable(code, langId, opts) {
    const lines = H.highlight(code, langId);
    const marked = new Set(opts.marked || []);
    return `<div class="code ${opts.cls || ""}" ${opts.interactive ? 'role="group" aria-label="Code — select the vulnerable lines"' : ""}>
      ${lines.map((html, i) => {
        const n = i + 1;
        const classes = ["line"];
        if (opts.show && marked.has(n)) classes.push(opts.markClass);
        if (opts.selected && opts.selected.has(n)) classes.push("sel");
        const attrs = opts.interactive
          ? `role="button" tabindex="0" data-line="${n}" aria-pressed="${opts.selected && opts.selected.has(n) ? "true" : "false"}"`
          : "";
        return `<div class="${classes.join(" ")}" ${attrs}><span class="ln">${n}</span><span class="lc">${html || " "}</span></div>`;
      }).join("")}
    </div>`;
  }

  function renderCwe(id, langId, fresh = false) {
    const c = CWE_BY_ID[id];
    const lang = LANG_BY_ID[langId];
    const ex = lang.examples[id];
    const idx = C.cwes.indexOf(c);
    const prev = C.cwes[idx - 1];
    const next = C.cwes[idx + 1];
    const prior = spotState(id, langId);
    page = { id, langId, selected: new Set(), attempts: 0, done: !!prior && !fresh, view: "both", quiz: {} };
    store.set("lang", langId);
    document.title = `${rankLabel(c)} ${c.short} in ${lang.name} — Secure Coding Academy`;

    app.innerHTML = `
      <nav class="crumbs" aria-label="Breadcrumb"><a href="#/">All weaknesses</a> <span>/</span> <span>${rankLabel(c)}</span></nav>
      <header class="cwe-head">
        <div class="cwe-meta">
          <span class="rank rank-lg">${rankLabel(c)}</span>
          <a class="cwe-id" href="https://cwe.mitre.org/data/definitions/${c.id}.html" target="_blank" rel="noopener">CWE-${c.id} ↗</a>
          <span class="tag">${esc(c.category)}</span>
        </div>
        <h1>${esc(c.short)}</h1>
        <p class="fullname">${esc(c.name)}</p>
        <dl class="facts">
          ${c.score != null ? `<div><dt>Score</dt><dd>${c.score}</dd></div>` : ""}
          ${c.kev != null ? `<div><dt title="CVEs in CISA's Known Exploited Vulnerabilities catalog">Exploited in the wild (KEV)</dt><dd>${c.kev}</dd></div>` : ""}
          ${c.lastYear ? `<div><dt>Rank in 2024</dt><dd>${c.lastYear === "N/A" ? "new" : "#" + esc(c.lastYear)}</dd></div>` : ""}
        </dl>
      </header>

      <section class="two-col">
        <div class="explain"><h2>What it is</h2>${paras(c.summary)}</div>
        <div class="explain explain-impact"><h2>What attackers get</h2>${paras(c.impact)}</div>
      </section>

      <div class="lang-tabs" role="tablist" aria-label="Language">
        ${C.languages.map((l) => {
          const s = spotState(id, l.id);
          const has = !!l.examples[id];
          return `<a role="tab" aria-selected="${l.id === langId}" class="lang-tab ${l.id === langId ? "on" : ""} ${has ? "" : "disabled"}" href="${has ? `#/cwe/${id}/${l.id}` : "#"}">${esc(l.name)}${s === "solved" ? ' <span class="ok">✓</span>' : s ? ' <span class="half">◐</span>' : ""}</a>`;
        }).join("")}
      </div>

      ${ex ? `
      <section class="exercise" data-exercise>
        <div class="ex-head">
          <div>
            <h2><span class="step">1</span> Spot the bug</h2>
            <p class="muted">${esc(ex.context)}</p>
          </div>
          ${ex.applicability === "limited" ? `<details class="applies"><summary>⚠ How this applies to ${esc(lang.name)}</summary><p>${inline(lang.memoryNote)}</p></details>` : ""}
        </div>
        <p class="instructions" data-instructions>Tap the line${ex.vulnerable.lines.length > 1 ? "(s)" : ""} you think ${ex.vulnerable.lines.length > 1 ? "are" : "is"} vulnerable, then press <strong>Check</strong>.</p>
        <div data-vuln-code></div>
        <div class="ex-actions" data-actions>
          <button class="btn btn-primary" data-check disabled>Check</button>
          <button class="btn" data-hint>Hint</button>
          <button class="btn btn-ghost" data-reveal>Show me</button>
        </div>
        <div class="feedback" role="status" aria-live="polite" data-feedback></div>
        <div data-solution hidden></div>
      </section>` : `<section class="exercise"><p>No ${esc(lang.name)} example for this weakness yet — contributions welcome!</p></section>`}

      ${c.playground && PG[c.playground] ? `<section class="lab" data-lab="${c.playground}"></section>` : ""}

      <section class="prevention">
        <h2>Prevention checklist</h2>
        <ul class="checklist">${c.prevention.map((p) => `<li>${inline(p)}</li>`).join("")}</ul>
      </section>

      <section class="quiz" data-quiz>
        <h2>Check your understanding</h2>
        ${c.quiz.map((q, qi) => `
          <fieldset class="q" data-q="${qi}">
            <legend>${qi + 1}. ${inline(q.q)}</legend>
            ${q.options.map((o, oi) => `<button class="opt" data-opt="${oi}">${inline(o)}</button>`).join("")}
            <div class="q-explain" hidden></div>
          </fieldset>`).join("")}
        <p class="quiz-score" data-quiz-score aria-live="polite"></p>
      </section>

      <nav class="pager">
        ${prev ? `<a class="btn" href="#/cwe/${prev.id}/${langId}">← ${rankLabel(prev)} ${esc(prev.short)}</a>` : "<span></span>"}
        ${next ? `<a class="btn btn-primary" href="#/cwe/${next.id}/${langId}">${rankLabel(next)} ${esc(next.short)} →</a>` : `<a class="btn btn-primary" href="#/progress">See your progress →</a>`}
      </nav>`;

    if (ex) {
      drawVuln();
      if (page.done) showSolution(prior === "solved" ? "Already solved — here's the breakdown again." : "Previously revealed. Try it again in another language!", prior === "solved");
    }
    if (c.playground && PG[c.playground]) setupLab(app.querySelector("[data-lab]"), PG[c.playground]);
    window.scrollTo(0, 0);
  }

  function drawVuln() {
    const ex = LANG_BY_ID[page.langId].examples[page.id];
    const holder = app.querySelector("[data-vuln-code]");
    holder.innerHTML = codeTable(ex.vulnerable.code, page.langId, {
      interactive: !page.done, selected: page.selected, marked: ex.vulnerable.lines,
      show: page.done, markClass: "bad", cls: page.done ? "" : "code-pick",
    });
    const check = app.querySelector("[data-check]");
    if (check) check.disabled = page.selected.size === 0;
  }

  function toggleLine(n) {
    if (page.done) return;
    if (page.selected.has(n)) page.selected.delete(n); else page.selected.add(n);
    drawVuln();
    const el = app.querySelector(`[data-line="${n}"]`);
    if (el) el.focus();
  }

  function check() {
    const ex = LANG_BY_ID[page.langId].examples[page.id];
    const target = new Set(ex.vulnerable.lines);
    const sel = [...page.selected];
    const hits = sel.filter((n) => target.has(n));
    const misses = sel.filter((n) => !target.has(n));
    page.attempts++;
    const fb = app.querySelector("[data-feedback]");

    if (hits.length && !misses.length) {
      progress.spotted[`${page.id}/${page.langId}`] = "solved";
      saveProgress();
      page.done = true;
      const all = hits.length === target.size;
      showSolution(all
        ? `Correct${page.attempts === 1 ? " on the first try" : ""}! That's the vulnerable code.`
        : `Correct! You found ${hits.length === 1 ? "a" : "some"} vulnerable line${hits.length > 1 ? "s" : ""}; all of them are now highlighted.`, true);
      drawVuln();
      return;
    }
    // mark wrong picks briefly
    for (const n of misses) app.querySelector(`[data-line="${n}"]`)?.classList.add("wrong");
    fb.className = "feedback fb-bad";
    fb.textContent = hits.length
      ? `Close — ${hits.length} of your lines ${hits.length === 1 ? "is" : "are"} right, but ${misses.length} ${misses.length === 1 ? "isn't" : "aren't"} the problem. Deselect the extras.`
      : page.attempts >= 2
        ? "Not quite. Try the hint, or press “Show me”."
        : "Not quite — those lines look fine. Where does untrusted data reach something dangerous?";
  }

  function showSolution(message, good) {
    const ex = LANG_BY_ID[page.langId].examples[page.id];
    const fb = app.querySelector("[data-feedback]");
    fb.className = "feedback " + (good ? "fb-good" : "fb-info");
    fb.textContent = message;
    app.querySelector("[data-actions]").hidden = true;
    app.querySelector("[data-instructions]").hidden = true;
    const sol = app.querySelector("[data-solution]");
    sol.hidden = false;
    sol.innerHTML = `
      <div class="why"><h3>Why it's vulnerable</h3>${paras(ex.why)}</div>
      <div class="fix-head">
        <h2><span class="step step-good">2</span> The fix</h2>
        <div class="seg" role="tablist" aria-label="Code view">
          <button role="tab" data-view="both" aria-selected="${page.view === "both"}">Side by side</button>
          <button role="tab" data-view="vuln" aria-selected="${page.view === "vuln"}">Vulnerable</button>
          <button role="tab" data-view="secure" aria-selected="${page.view === "secure"}">Secure</button>
        </div>
      </div>
      <div class="compare view-${page.view}" data-compare>
        <div class="pane pane-vuln"><div class="pane-label bad-label">✗ Vulnerable</div>${codeTable(ex.vulnerable.code, page.langId, { marked: ex.vulnerable.lines, show: true, markClass: "bad" })}</div>
        <div class="pane pane-secure"><div class="pane-label good-label">✓ Secure</div>${codeTable(ex.secure.code, page.langId, { marked: ex.secure.lines, show: true, markClass: "good" })}</div>
      </div>
      <div class="why why-good"><h3>How the fix works</h3>${paras(ex.fix)}</div>
      <div class="ex-actions"><button class="btn btn-ghost" data-retry>Try again</button></div>`;
    // the first code view is redundant once the comparison is shown
    app.querySelector("[data-vuln-code]").hidden = true;
  }

  function setView(v) {
    page.view = v;
    const cmp = app.querySelector("[data-compare]");
    cmp.className = `compare view-${v}`;
    app.querySelectorAll("[data-view]").forEach((b) => b.setAttribute("aria-selected", b.dataset.view === v));
  }

  function setupLab(el, lab) {
    el.innerHTML = `
      <h2>🧪 ${esc(lab.title)}</h2>
      <p class="muted">${lab.intro}</p>
      <label class="lab-input"><span>${esc(lab.label)}</span><input type="text" spellcheck="false" autocomplete="off" value="${esc(lab.presets[1] || lab.presets[0])}" data-lab-input></label>
      <div class="presets">${lab.presets.map((p) => `<button class="chip chip-small chip-mono" data-preset="${esc(p)}">${esc(p)}</button>`).join("")}</div>
      <div class="lab-grid">
        <div class="lab-pane"><div class="pane-label bad-label">✗ Vulnerable code</div><div data-lab-vuln></div><p class="verdict" data-lab-vv></p></div>
        <div class="lab-pane"><div class="pane-label good-label">✓ Secure code</div><div data-lab-sec></div><p class="verdict" data-lab-sv></p></div>
      </div>
      <p class="fineprint">Simulation only: nothing you type is executed or sent anywhere.</p>`;
    const input = el.querySelector("[data-lab-input]");
    const update = () => {
      const r = lab.run(input.value);
      el.querySelector("[data-lab-vuln]").innerHTML = r.vulnerable;
      el.querySelector("[data-lab-sec]").innerHTML = r.secure;
      const vv = el.querySelector("[data-lab-vv]");
      vv.textContent = r.vulnerableVerdict.text;
      vv.className = "verdict " + (r.vulnerableVerdict.bad ? "v-bad" : "v-ok");
      const sv = el.querySelector("[data-lab-sv]");
      sv.textContent = r.secureVerdict.text;
      sv.className = "verdict v-good";
    };
    input.addEventListener("input", update);
    el.addEventListener("click", (e) => {
      const b = e.target.closest("[data-preset]");
      if (!b) return;
      input.value = b.dataset.preset;
      update();
    });
    update();
  }

  function answerQuiz(qi, oi) {
    const c = CWE_BY_ID[page.id];
    if (page.quiz[qi] !== undefined) return;
    page.quiz[qi] = oi;
    const q = c.quiz[qi];
    const fs = app.querySelector(`[data-q="${qi}"]`);
    fs.querySelectorAll(".opt").forEach((b, i) => {
      b.disabled = true;
      if (i === q.answer) b.classList.add("opt-right");
      else if (i === oi) b.classList.add("opt-wrong");
    });
    const ex = fs.querySelector(".q-explain");
    ex.hidden = false;
    ex.innerHTML = `<strong>${oi === q.answer ? "Correct." : "Not quite."}</strong> ${inline(q.explain)}`;
    const answered = Object.keys(page.quiz).length;
    if (answered === c.quiz.length) {
      const correct = c.quiz.filter((qq, i) => page.quiz[i] === qq.answer).length;
      const best = quizState(page.id);
      if (!best || correct >= best.correct) progress.quiz[page.id] = { correct, total: c.quiz.length };
      saveProgress();
      app.querySelector("[data-quiz-score]").innerHTML =
        `You scored <strong>${correct}/${c.quiz.length}</strong>. ${correct === c.quiz.length ? "Perfect! 🎉" : '<button class="btn btn-small" data-quiz-retry>Retry quiz</button>'}`;
    }
  }

  // ---------- about ----------
  function renderAbout() {
    document.title = "About — Secure Coding Academy";
    app.innerHTML = `
      <section class="panel prose">
        <h1>How it works</h1>
        <ol class="how">
          <li><strong>Spot the bug.</strong> Each weakness comes with a short, realistic snippet in your language. Tap the line(s) you think are vulnerable.</li>
          <li><strong>Learn the fix.</strong> Compare the vulnerable and secure versions side by side, with the changed lines highlighted and explained.</li>
          <li><strong>Break it (safely).</strong> Injection-style weaknesses have a lab where you try real payloads against a simulation of both versions.</li>
          <li><strong>Check yourself.</strong> A short quiz per weakness, and a progress map across all languages.</li>
        </ol>

        <h2>Why these weaknesses?</h2>
        <p>The list is the <a href="${C.list.url}" target="_blank" rel="noopener">${esc(C.list.name)}</a>, published by MITRE and CISA. It ranks weaknesses by how often they caused real CVEs and how severe those were. The "KEV" number shows how many of those CVEs are in CISA's catalog of vulnerabilities known to be exploited in the wild.</p>
        <p>Lessons marked <strong>Extra</strong> cover important weaknesses that sit just outside the current list (for example, ones that dropped off it or are on MITRE's "On the Cusp" list). They have no rank of their own and come after #25.</p>

        <h2>Why these languages?</h2>
        <p>We started with five of the most widely used languages: <strong>${C.languages.map((l) => esc(l.name)).join(", ")}</strong> — covering web back ends, browsers, enterprise systems and native code. More languages are planned; the content format makes adding one a matter of writing a single Markdown file.</p>

        <h2>Memory-safe languages and memory bugs</h2>
        <p>Seven entries (out-of-bounds read/write, buffer overflows, use-after-free, NULL dereference) are classic C/C++ problems. Rather than skip them for Python, JavaScript, Java and C#, each example shows <em>where the weakness still bites</em> in that language — unsafe/native code, pooled buffers, WebAssembly memory, or the denial-of-service form it takes. Those examples are labelled <em>"How this applies to…"</em>.</p>

        <h2>Contributing</h2>
        <p>All content lives in Markdown under <code>content/</code>. Mark vulnerable lines with <code>&gt;&gt;&gt; </code> and fixed lines with <code>+++ </code>, run <code>node scripts/build.mjs</code>, and open a pull request. See <code>CONTRIBUTING.md</code> in the repository.</p>

        <h2>Disclaimer</h2>
        <p>Examples are deliberately short and focus on one weakness each. The "secure" versions show the key fix, not a complete hardened application. Never deploy the vulnerable snippets.</p>

        <p class="muted">Content build: ${esc(C.generated)}.</p>
      </section>`;
  }

  // ---------- events ----------
  app.addEventListener("click", (e) => {
    const t = e.target;
    let el;
    if ((el = t.closest("[data-set-lang]"))) {
      store.set("lang", el.dataset.setLang);
      renderHome();
    } else if ((el = t.closest("[data-cat]"))) {
      homeFilter.category = el.dataset.cat;
      app.querySelectorAll("[data-cat]").forEach((b) => b.classList.toggle("chip-on", b === el));
      renderGrid();
    } else if ((el = t.closest("[data-line]"))) {
      toggleLine(Number(el.dataset.line));
    } else if (t.closest("[data-check]")) {
      check();
    } else if (t.closest("[data-hint]")) {
      const c = CWE_BY_ID[page.id];
      const fb = app.querySelector("[data-feedback]");
      fb.className = "feedback fb-info";
      fb.textContent = "Hint: " + (HINTS[c.category] || "Follow the untrusted input.");
    } else if (t.closest("[data-reveal]")) {
      if (!progress.spotted[`${page.id}/${page.langId}`]) {
        progress.spotted[`${page.id}/${page.langId}`] = "revealed";
        saveProgress();
      }
      page.done = true;
      showSolution("Here's the answer. The highlighted lines are where the weakness lives.", false);
      drawVuln();
    } else if (t.closest("[data-retry]")) {
      renderCwe(page.id, page.langId, true);
      app.querySelector("[data-exercise]").scrollIntoView();
    } else if ((el = t.closest("[data-view]"))) {
      setView(el.dataset.view);
    } else if ((el = t.closest("[data-opt]"))) {
      answerQuiz(Number(el.closest("[data-q]").dataset.q), Number(el.dataset.opt));
    } else if (t.closest("[data-quiz-retry]")) {
      page.quiz = {};
      app.querySelectorAll("[data-q]").forEach((fs) => {
        fs.querySelectorAll(".opt").forEach((b) => { b.disabled = false; b.classList.remove("opt-right", "opt-wrong"); });
        fs.querySelector(".q-explain").hidden = true;
      });
      app.querySelector("[data-quiz-score]").textContent = "";
    } else if (t.closest("[data-reset]")) {
      if (t.closest("[data-reset]").dataset.confirm === "1") {
        progress = { spotted: {}, quiz: {} };
        saveProgress();
        renderMatrix();
      } else {
        const b = t.closest("[data-reset]");
        b.dataset.confirm = "1";
        b.textContent = "Click again to confirm reset";
      }
    }
  });

  app.addEventListener("keydown", (e) => {
    const line = e.target.closest && e.target.closest("[data-line]");
    if (line && (e.key === "Enter" || e.key === " ")) {
      e.preventDefault();
      toggleLine(Number(line.dataset.line));
    } else if (line && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      e.preventDefault();
      const sib = e.key === "ArrowDown" ? line.nextElementSibling : line.previousElementSibling;
      if (sib) sib.focus();
    }
  });

  app.addEventListener("input", (e) => {
    if (e.target.matches("[data-search]")) {
      homeFilter.query = e.target.value;
      renderGrid();
    }
  });

  // theme toggle
  const themeBtn = document.getElementById("theme-toggle");
  const applyTheme = (t) => {
    document.documentElement.dataset.theme = t;
    themeBtn.setAttribute("aria-label", t === "dark" ? "Switch to light theme" : "Switch to dark theme");
    themeBtn.textContent = t === "dark" ? "☀" : "☾";
  };
  applyTheme(store.get("theme", window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
  themeBtn.addEventListener("click", () => {
    const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    store.set("theme", t);
    applyTheme(t);
  });

  window.addEventListener("hashchange", render);
  render();
})();
