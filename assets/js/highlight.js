// Tiny dependency-free syntax highlighter. Returns an array of HTML strings, one per line,
// so the code viewer can keep line-level interactivity. Good enough for teaching snippets.
(function () {
  const KW = {
    python: "and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield match case None True False self",
    javascript: "async await break case catch class const continue default delete do else export extends finally for from function if import in instanceof let new of return static super switch this throw try typeof var void while yield null undefined true false",
    java: "abstract boolean break byte case catch char class const continue default do double else enum extends final finally float for if implements import instanceof int interface long native new package private protected public record return short static super switch synchronized this throw throws transient try var void volatile while true false null",
    csharp: "abstract as async await base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly record ref return sbyte sealed short sizeof stackalloc static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using var virtual void volatile while when and or not",
    go: "break case chan const continue default defer else fallthrough for func go goto if import interface map package range return select struct switch type var nil true false iota any bool byte rune string error int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 uintptr float32 float64",
    php: "abstract and array as bool break callable case catch class clone const continue declare default do echo else elseif empty enum exit extends false final finally float fn for foreach function global goto if implements include include_once instanceof int interface isset iterable list match mixed namespace never new null object or print private protected public readonly require require_once return self static string switch this throw trait true try unset use var void while xor yield",
    cpp: "auto bool break case catch char class const constexpr continue default delete do double else enum extern false float for goto if inline int long namespace new nullptr operator private protected public return short signed sizeof static static_cast const_cast reinterpret_cast struct switch template this throw true try typedef typename union unsigned using virtual void volatile while size_t uint8_t uint16_t uint32_t uint64_t int32_t ssize_t pid_t NULL",
  };
  const SETS = Object.fromEntries(Object.entries(KW).map(([k, v]) => [k, new Set(v.split(" "))]));

  const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  const span = (cls, s) => `<span class="tok-${cls}">${esc(s)}</span>`;

  function highlight(code, lang) {
    const kw = SETS[lang] || new Set();
    const hashComment = lang === "python";
    const hashDirective = lang === "cpp" || lang === "csharp";
    const out = [];
    let inBlock = false;   // inside /* ... */
    let inTriple = null;   // inside python """ or '''

    for (const line of code.split("\n")) {
      let html = "";
      let i = 0;

      if (hashDirective && /^\s*#\s*\w/.test(line) && !inBlock) {
        out.push(span("meta", line));
        continue;
      }

      while (i < line.length) {
        const rest = line.slice(i);

        if (inBlock) {
          const end = rest.indexOf("*/");
          const chunk = end < 0 ? rest : rest.slice(0, end + 2);
          html += span("comment", chunk);
          i += chunk.length;
          if (end >= 0) inBlock = false;
          continue;
        }
        if (inTriple) {
          const end = rest.indexOf(inTriple);
          const chunk = end < 0 ? rest : rest.slice(0, end + 3);
          html += span("string", chunk);
          i += chunk.length;
          if (end >= 0) inTriple = null;
          continue;
        }

        let m;
        if (lang === "php" && (m = rest.match(/^\$(?!this\b)[A-Za-z_]\w*/))) {   // $list or $class is a name, not a keyword
          html += esc(m[0]);
          i += m[0].length;
          continue;
        }
        if (!hashComment && rest.startsWith("/*")) { inBlock = true; continue; }
        if ((!hashComment && rest.startsWith("//")) || (hashComment && rest[0] === "#")) {
          html += span("comment", rest);
          break;
        }
        if (lang === "python" && (m = rest.match(/^[rbfu]{0,2}("""|''')/i))) {
          inTriple = m[1];
          const start = m[0];
          const end = rest.indexOf(inTriple, start.length);
          const chunk = end < 0 ? rest : rest.slice(0, end + 3);
          html += span("string", chunk);
          i += chunk.length;
          if (end >= 0) inTriple = null;
          continue;
        }
        // strings: optional prefix (f, r, b, @, $, u8, L, R"...") then quote
        if ((m = rest.match(/^(?:[rbfu]{1,2}|[@$]{1,2}|u8|L)?("(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?|`(?:[^`\\]|\\.)*`?)/i))) {
          html += span("string", m[0]);
          i += m[0].length;
          continue;
        }
        if ((m = rest.match(/^(?:0x[\da-f']+|\d[\d_']*(?:\.\d+)?(?:e[+-]?\d+)?)[a-z]*/i))) {
          html += span("number", m[0]);
          i += m[0].length;
          continue;
        }
        if ((m = rest.match(/^@[A-Za-z_][\w.]*/)) && (lang === "java" || lang === "python")) {
          html += span("meta", m[0]);
          i += m[0].length;
          continue;
        }
        if ((m = rest.match(/^[A-Za-z_][\w]*/))) {
          const w = m[0];
          const after = line.slice(i + w.length);
          if (kw.has(w)) html += span("keyword", w);
          else if (/^\s*\(/.test(after)) html += span("fn", w);
          else if (/^[A-Z]/.test(w) && lang !== "python") html += span("type", w);
          else html += esc(w);
          i += w.length;
          continue;
        }
        html += esc(rest[0]);
        i += 1;
      }
      out.push(html);
    }
    return out;
  }

  window.SCAHighlight = { highlight, escapeHtml: esc };
})();
