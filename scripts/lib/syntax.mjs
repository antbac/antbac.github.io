// Syntax check for the code examples: finds the slips a reader would hit when copying one (a brace
// or quote lost while editing or trimming a snippet). scripts/lib/content.mjs runs it on every
// Vulnerable and Secure block. No dependencies, and no example is ever executed.
//
// JavaScript is parsed by Node itself, so any syntax error is found. The other languages have no
// parser here, so only their brackets are compared, ignoring strings and comments.

import vm from "node:vm";

// What to skip before counting brackets, per language id. A language that isn't listed isn't checked.
const C_COMMENTS = String.raw`\/\/[^\n]*|\/\*[\s\S]*?\*\/`;
const QUOTED = String.raw`"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'`;
const TRIPLE = String.raw`"""[\s\S]*?"""`;
const SKIP = {
  python: [String.raw`#[^\n]*`, TRIPLE, String.raw`'''[\s\S]*?'''`, QUOTED],
  java: [C_COMMENTS, TRIPLE, QUOTED],
  csharp: [C_COMMENTS, TRIPLE, String.raw`(?:@\$?|\$@)"(?:""|[^"])*"`, QUOTED], // @"..." has no \ escapes
  cpp: [C_COMMENTS, String.raw`R"\([\s\S]*?\)"`, QUOTED],
  go: [C_COMMENTS, "`[^`]*`", QUOTED],
  // Strings may span lines, "?>" ends a line comment, and #[...] is an attribute, not a comment.
  php: [String.raw`(?:\/\/|#(?!\[))(?:(?!\?>)[^\n])*|\/\*[\s\S]*?\*\/`, String.raw`"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'`],
};

const PAIRS = { ")": "(", "]": "[", "}": "{" };
const lineAt = (code, index) => code.slice(0, index).split("\n").length;

function bracketProblem(code, langId) {
  // Blank out strings and comments, keeping line breaks so that line numbers stay right.
  const bare = code.replace(new RegExp(SKIP[langId].join("|"), "g"), (m) => m.replace(/[^\n]/g, " "));
  const open = [];
  for (const { 0: c, index } of bare.matchAll(/[()[\]{}]/g)) {
    if (!PAIRS[c]) open.push({ c, index });
    else if (open.pop()?.c !== PAIRS[c]) return `line ${lineAt(bare, index)}: "${c}" doesn't match an open bracket`;
  }
  const last = open.pop();
  return last ? `line ${lineAt(bare, last.index)}: "${last.c}" is never closed` : null;
}

function javascriptProblem(code) {
  // vm.Script only compiles. It reads scripts, not modules, so drop the import and export keywords,
  // and wrap the snippet in an async function, where a top-level await or return is allowed.
  const blank = (m) => m.replace(/[^\n]/g, " ");
  const script = code
    .replace(/^import\s+(?:[\w$*{][^;"']*?\sfrom\s+)?(["'])[^"'\n]+\1;?/gm, blank)
    .replace(/^export\s+default\s+/gm, "void ")
    .replace(/^export\s+/gm, "")
    .replace(/\bimport\.meta\b/g, "({})");
  try {
    new vm.Script(`(async () => {${script}\n})`, { filename: "example" });
    return null;
  } catch (e) {
    const line = (String(e.stack).match(/^example:(\d+)/) || [])[1];
    return `${line ? `line ${line}: ` : ""}${e.message}`;
  }
}

// The first problem in an example's code, e.g. `line 3: "(" is never closed`, or null.
export function syntaxProblem(code, langId) {
  if (langId === "javascript") return javascriptProblem(code);
  return SKIP[langId] ? bracketProblem(code, langId) : null;
}
