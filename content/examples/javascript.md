---
id: javascript
name: JavaScript
ext: js
order: 2
frameworks: Node.js, Express, browser DOM, WebAssembly
memoryNote: JavaScript engines check bounds and collect garbage, so you can't corrupt V8's memory from normal code. The memory weaknesses come back through shared/pooled buffers, uninitialized Buffers, object pools and WebAssembly linear memory — which is what these examples show.
---

# CWE-79
applicability: native
context: Browser DOM

## Vulnerable
```js
// https://example.com/welcome?name=...
const params = new URLSearchParams(location.search);
const name = params.get("name") ?? "guest";

>>> document.querySelector("#greeting").innerHTML = `Hello, ${name}!`;
```

## Secure
```js
const params = new URLSearchParams(location.search);
const name = params.get("name") ?? "guest";

+++ document.querySelector("#greeting").textContent = `Hello, ${name}!`;

// If you genuinely need to render user-provided HTML, sanitize it first:
// el.innerHTML = DOMPurify.sanitize(userHtml);
```

## Why
`innerHTML` parses the string as HTML. `?name=<img src=x onerror=alert(document.cookie)>` creates an image whose error handler runs the attacker's code — a DOM-based XSS that never touches your server.

## Fix
`textContent` inserts plain text; the browser never parses it as markup. Frameworks like React and Vue escape by default — the danger is their escape hatches (`dangerouslySetInnerHTML`, `v-html`).

# CWE-89
applicability: native
context: Express + node-postgres (pg)

## Vulnerable
```js
app.get("/users", async (req, res) => {
>>>   const sql = `SELECT id, email FROM users WHERE username = '${req.query.username}'`;
>>>   const { rows } = await pool.query(sql);
  res.json(rows);
});
```

## Secure
```js
app.get("/users", async (req, res) => {
+++   const { rows } = await pool.query(
+++     "SELECT id, email FROM users WHERE username = $1",
+++     [String(req.query.username ?? "")],
+++   );
  res.json(rows);
});
```

## Why
Template literals are just string concatenation. `?username=' OR '1'='1` turns the WHERE clause into a condition that's always true and dumps every user.

## Fix
Pass values as parameters (`$1`, `$2` in pg; `?` in mysql2). The driver sends them separately from the SQL text. `String(...)` also stops Express from handing you an array or object from `?username[]=...`.

# CWE-352
applicability: native
context: Express + express-session

## Vulnerable
```js
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
app.use(express.urlencoded({ extended: false }));

app.post("/account/email", requireLogin, async (req, res) => {
>>>   await db.users.update(req.session.userId, { email: req.body.email });
  res.redirect("/account");
});
```

## Secure
```js
import crypto from "node:crypto";

app.use(session({
  secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
+++   cookie: { httpOnly: true, secure: true, sameSite: "lax" },
}));
app.use(express.urlencoded({ extended: false }));

// Give every session a random token and expose it to templates
app.use((req, res, next) => {
  req.session.csrfToken ??= crypto.randomBytes(32).toString("hex");
  res.locals.csrfToken = req.session.csrfToken;   // <input type="hidden" name="_csrf" ...>
  next();
});

+++ function csrfCheck(req, res, next) {
+++   const sent = Buffer.from(String(req.body._csrf ?? ""));
+++   const expected = Buffer.from(req.session.csrfToken);
+++   if (sent.length !== expected.length || !crypto.timingSafeEqual(sent, expected)) {
+++     return res.status(403).send("Invalid CSRF token");
+++   }
+++   next();
+++ }

app.post("/account/email", requireLogin, csrfCheck, async (req, res) => {
  await db.users.update(req.session.userId, { email: req.body.email });
  res.redirect("/account");
});
```

## Why
A page on `evil.example` can auto-submit a form to `/account/email`. The browser sends the session cookie along, so the server happily changes the victim's email.

## Fix
The token lives in the session and is embedded in your own forms; another site can't read it, so it can't forge a valid request. `sameSite: "lax"` stops cross-site POSTs from carrying the cookie at all.

# CWE-862
applicability: native
context: Express

## Vulnerable
```js
app.delete("/api/users/:id", requireLogin, async (req, res) => {
>>>   await db.users.delete(req.params.id);
  res.sendStatus(204);
});
```

## Secure
```js
const requireRole = (role) => (req, res, next) =>
+++   req.user?.roles.includes(role) ? next() : res.sendStatus(403);

+++ app.delete("/api/users/:id", requireLogin, requireRole("admin"), async (req, res) => {
  await db.users.delete(req.params.id);
  res.sendStatus(204);
});
```

## Why
`requireLogin` only checks that *someone* is logged in. Any user can call `DELETE /api/users/1` — hiding the button in the admin UI doesn't stop a direct request.

## Fix
Authorize every privileged route on the server with a reusable middleware, so the rule is visible right in the route definition.

# CWE-787
applicability: limited
context: Node.js Buffer pool

## Vulnerable
```js
// Small Buffers are carved out of one shared 8 KB pool (Buffer.poolSize)
const header = Buffer.allocUnsafe(16);

function setField(offset, bytes) {           // values come from a client message
>>>   const view = new Uint8Array(header.buffer, offset, bytes.length);
>>>   view.set(bytes);
}
```

## Secure
```js
const header = Buffer.alloc(16);              // zero-filled, not taken from the pool

function setField(offset, bytes) {
+++   if (!Number.isInteger(offset) || offset < 0 || offset + bytes.length > header.length) {
+++     throw new RangeError("field outside header");
+++   }
+++   header.set(bytes, offset);                  // relative to *this* Buffer, bounds-checked
}
```

## Why
`header.buffer` is not the 16-byte Buffer — it's the whole shared 8 KB pool, and offsets into it ignore `header.byteOffset`. Writes land in *other* Buffers that happen to live in the same pool (other requests' data), with no error.

## Fix
Write through the Buffer itself and validate offset + length: `buf.set()` throws `RangeError` past the end (a plain out-of-range index write like `buf[99] = x` is silently ignored — no corruption, but no error either). If you need the underlying `ArrayBuffer`, always add `buf.byteOffset` and limit to `buf.length`.

# CWE-22
applicability: native
context: Express + node:path

## Vulnerable
```js
import path from "node:path";

const BASE = "/srv/app/files";

app.get("/download", (req, res) => {
>>>   res.sendFile(path.join(BASE, String(req.query.file)));
});
```

## Secure
```js
import path from "node:path";

const BASE = path.resolve("/srv/app/files");

app.get("/download", (req, res) => {
+++   const target = path.resolve(BASE, String(req.query.file));
+++   if (!target.startsWith(BASE + path.sep)) return res.sendStatus(404);
  res.sendFile(target);
});

// Equivalent built-in protection: res.sendFile(name, { root: BASE })
```

## Why
`path.join` happily normalizes `../../etc/passwd` into `/etc/passwd`, so the request reads any file the Node process can access.

## Fix
Resolve the final absolute path and verify it is still inside `BASE` (note the trailing separator, so `/srv/app/files-secret` doesn't pass). `path.resolve` only works on the path text, so add `fs.realpath` if symlinks inside `BASE` could point elsewhere. The `root` option of `sendFile` blocks escapes for you by rejecting any path containing `..` (403).

# CWE-416
applicability: limited
context: Object pool reuse

## Vulnerable
```js
const pool = [];
const acquire = () => pool.pop() ?? { userId: null, data: Buffer.alloc(64 * 1024) };
const release = (ctx) => pool.push(ctx);

app.post("/upload", requireLogin, async (req, res) => {
  const ctx = acquire();
  ctx.userId = req.user.id;
  await readBodyInto(req, ctx.data);
>>>   release(ctx);                               // returned to the pool too early
  await audit.log(req.user.id);                // other requests run during this await
>>>   await saveForUser(ctx.userId, ctx.data);    // ctx may now hold another user's data
  res.sendStatus(201);
});
```

## Secure
```js
app.post("/upload", requireLogin, async (req, res) => {
  const ctx = acquire();
  try {
    ctx.userId = req.user.id;
    await readBodyInto(req, ctx.data);
    await audit.log(req.user.id);
    await saveForUser(ctx.userId, ctx.data);
    res.sendStatus(201);
  } finally {
+++     ctx.userId = null;
+++     ctx.data.fill(0);
+++     release(ctx);                             // only after the last use
  }
});
```

## Why
The garbage collector prevents classic use-after-free, but an object pool brings the pattern back: after `release`, the object can be handed to another request while this one still uses it — mixing or leaking users' data.

## Fix
Release pooled objects only after their final use (a `finally` block makes that structural), and wipe them before reuse.

# CWE-125
applicability: limited
context: Node.js net socket + Buffer.allocUnsafe

## Vulnerable
```js
socket.on("data", (packet) => {
  const claimed = packet.readUInt16BE(0);       // length field from the sender
>>>   const reply = Buffer.allocUnsafe(claimed);    // uninitialized memory
  packet.copy(reply, 0, 2);                     // only copies what was really sent
>>>   socket.write(reply);                          // the rest is old heap contents
});
```

## Secure
```js
socket.on("data", (packet) => {
  if (packet.length < 2) return socket.destroy();
  const claimed = packet.readUInt16BE(0);
+++   if (claimed > packet.length - 2) return socket.destroy();
+++   socket.write(packet.subarray(2, 2 + claimed));   // never beyond the real data
});
```

## Why
`allocUnsafe` skips zero-filling for speed, so the Buffer contains whatever was in memory before — other connections' data, tokens, keys. Trusting the attacker's length field leaks it, Heartbleed-style.

## Fix
Validate the claimed length against the bytes actually received, and use `Buffer.alloc` (zero-filled) whenever a buffer might leave the process. (Strictly, leaking an uninitialized Buffer is CWE-908 rather than a true out-of-bounds read, which plain JavaScript can't perform. Also note that a TCP `data` event is a chunk of a byte stream, not one message — real code must buffer until a whole frame has arrived.)

# CWE-78
applicability: native
context: Express + child_process

## Vulnerable
```js
import { exec } from "node:child_process";

app.get("/ping", (req, res) => {
>>>   exec(`ping -c 1 ${req.query.host}`, (err, stdout) => {
    res.type("text").send(stdout);
  });
});
```

## Secure
```js
import { execFile } from "node:child_process";

const HOSTNAME = /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/;

app.get("/ping", (req, res) => {
  const host = String(req.query.host ?? "");
+++   if (!HOSTNAME.test(host)) return res.sendStatus(400);
+++   execFile("ping", ["-c", "1", "--", host], { timeout: 5000 }, (err, stdout) => {
    res.type("text").send(stdout);
  });
});
```

## Why
`exec` runs the string through `/bin/sh`. `?host=8.8.8.8;cat /etc/passwd` executes a second command.

## Fix
`execFile` (and `spawn` without `shell: true`) runs the program directly with an argument array, so metacharacters are inert. Validation and `--` stop option injection.

# CWE-94
applicability: native
context: Express JSON API

## Vulnerable
```js
app.post("/calc", express.json(), (req, res) => {
>>>   const result = eval(req.body.expression);
  res.json({ result });
});
```

## Secure
```js
// A tiny recursive-descent parser: numbers, + - * / and parentheses only
function calculate(src) {
  const tokens = src.match(/\d+(?:\.\d+)?|[-+*/()]|\S/g) ?? [];
  let i = 0;
  const peek = () => tokens[i];
  const next = () => tokens[i++];

  function primary() {
    const t = next();
    if (t === "(") { const v = expr(); if (next() !== ")") throw new Error("expected )"); return v; }
    if (t === "-") return -primary();
    if (/^\d/.test(t ?? "")) return Number(t);
+++     throw new Error(`unexpected token: ${t}`);
  }
  function term() {
    let v = primary();
    while (peek() === "*" || peek() === "/") v = next() === "*" ? v * primary() : v / primary();
    return v;
  }
  function expr() {
    let v = term();
    while (peek() === "+" || peek() === "-") v = next() === "+" ? v + term() : v - term();
    return v;
  }

  const value = expr();
  if (i !== tokens.length) throw new Error("unexpected trailing input");
  return value;
}

app.post("/calc", express.json(), (req, res) => {
  const src = String(req.body.expression ?? "");
  if (src.length > 200) return res.sendStatus(400);
  try {
+++     res.json({ result: calculate(src) });
  } catch {
    res.sendStatus(400);
  }
});
```

## Why
`eval` executes arbitrary JavaScript with full Node privileges: `require('child_process').execSync('id').toString()` runs a shell command. `new Function(...)` and `vm.runInNewContext` are equally unsafe for untrusted code.

## Fix
Write (or use) a parser whose grammar can only express arithmetic. Unknown tokens are rejected instead of executed.

# CWE-120
applicability: limited
context: WebAssembly linear memory

## Vulnerable
```js
const { memory, alloc } = wasmInstance.exports;
const NAME_SIZE = 64;
const namePtr = alloc(NAME_SIZE);              // 64-byte buffer inside WASM memory

function storeName(name) {
  const bytes = new TextEncoder().encode(name);
>>>   new Uint8Array(memory.buffer, namePtr, bytes.length).set(bytes);
}
```

## Secure
```js
const { memory, alloc } = wasmInstance.exports;
const NAME_SIZE = 64;
const namePtr = alloc(NAME_SIZE);

function storeName(name) {
  const bytes = new TextEncoder().encode(name);
+++   if (bytes.length >= NAME_SIZE) throw new RangeError("name too long");
+++   const field = new Uint8Array(memory.buffer, namePtr, NAME_SIZE);
+++   field.fill(0);
+++   field.set(bytes);                            // field has the real size: bounds-checked
}
```

## Why
WebAssembly memory is one big array. The view is sized from the *input*, not from the buffer, so a long name silently overwrites whatever the WASM module stored after the 64 bytes — the same bug as `strcpy` in C, now in JavaScript.

## Fix
Size views by the destination buffer and check the input length first; then `set` throws instead of overflowing.

# CWE-434
applicability: native
context: Express + multer

## Vulnerable
```js
import multer from "multer";

const storage = multer.diskStorage({
  destination: "public/uploads",                     // served by express.static("public")
>>>   filename: (req, file, cb) => cb(null, file.originalname),
});
const upload = multer({ storage });

app.post("/avatar", upload.single("avatar"), (req, res) => res.send("uploaded"));
```

## Secure
```js
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import multer from "multer";
import { fileTypeFromBuffer } from "file-type";

const ALLOWED = { "image/png": "png", "image/jpeg": "jpg" };
+++ const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 2_000_000, files: 1 } });

app.post("/avatar", upload.single("avatar"), async (req, res) => {
  if (!req.file) return res.sendStatus(400);
+++   const type = await fileTypeFromBuffer(req.file.buffer);    // checks magic bytes
+++   if (!type || !ALLOWED[type.mime]) return res.sendStatus(400);
+++   const name = `${crypto.randomUUID()}.${ALLOWED[type.mime]}`;
+++   await fs.writeFile(path.join("/srv/app/uploads", name), req.file.buffer);  // not public
  res.status(201).json({ id: name });
});
```

## Why
Uploading `evil.html` or `evil.svg` puts attacker-controlled script on your origin (stored XSS); the original filename can also contain path tricks. Nothing limits size either.

## Fix
Detect the real type from the content, allow-list it, generate the filename yourself, cap the size, and store outside `public/`. Serve files through a route that sets `Content-Type` and `Content-Disposition` explicitly.

# CWE-476
applicability: native
context: Express 4 async handler

## Vulnerable
```js
app.get("/users/:id/city", async (req, res) => {
  const user = await db.users.findById(req.params.id);    // null when not found
>>>   res.json({ city: user.address.city });
});
```

## Secure
```js
app.get("/users/:id/city", async (req, res) => {
  const user = await db.users.findById(req.params.id);
+++   if (!user?.address) return res.sendStatus(404);
  res.json({ city: user.address.city });
});
```

## Why
For an unknown ID, `user` is `null` and `user.address` throws a `TypeError`. In Express 4 an async handler's rejection isn't caught by Express — on modern Node an unhandled rejection terminates the whole process, so one request takes the service down.

## Fix
Check for `null`/`undefined` (optional chaining helps) and return 404. TypeScript with `strictNullChecks` flags these at compile time; Express 5 also forwards async errors to the error handler.

# CWE-121
applicability: limited
context: Recursive JSON processing

## Vulnerable
```js
function countNodes(node) {
>>>   return 1 + (node.children ?? []).reduce((n, child) => n + countNodes(child), 0);
}

app.post("/tree", express.json(), (req, res) => {
  res.json({ count: countNodes(req.body) });
});
```

## Secure
```js
const MAX_DEPTH = 64;

function countNodes(root) {
  let count = 0;
  const stack = [[root, 1]];
  while (stack.length) {                           // explicit stack, no recursion
    const [node, depth] = stack.pop();
+++     if (depth > MAX_DEPTH) throw new RangeError("document nested too deeply");
    count++;
    for (const child of node.children ?? []) stack.push([child, depth + 1]);
  }
  return count;
}

app.post("/tree", express.json({ limit: "100kb" }), (req, res) => {
  try { res.json({ count: countNodes(req.body) }); }
  catch { res.sendStatus(400); }
});
```

## Why
JS has no stack buffers to smash, but deep recursion on attacker-shaped data throws `RangeError: Maximum call stack size exceeded`, which can crash workers (closely related to CWE-674).

## Fix
Walk untrusted structures iteratively with a depth limit, and cap the request body size.

# CWE-502
applicability: native
context: Express + node-serialize

## Vulnerable
```js
import serialize from "node-serialize";

app.get("/dashboard", (req, res) => {
  const raw = Buffer.from(req.cookies.prefs ?? "", "base64").toString();
>>>   const prefs = serialize.unserialize(raw);
  res.render("dashboard", { theme: prefs.theme });
});
```

## Secure
```js
// cookie-parser with a secret enables signed cookies: res.cookie("prefs", value, { signed: true })
app.use(cookieParser(process.env.COOKIE_SECRET));

app.get("/dashboard", (req, res) => {
  let prefs = {};
  try {
+++     prefs = JSON.parse(req.signedCookies.prefs ?? "{}");   // data only, tamper-proof
  } catch { /* ignore malformed cookie */ }
+++   const theme = prefs.theme === "dark" ? "dark" : "light";
  res.render("dashboard", { theme });
});
```

## Why
`node-serialize` revives functions: a cookie containing `{"x":"_$$ND_FUNC$$_function(){require('child_process').exec('...')}()"}` executes as soon as it's unserialized.

## Fix
Use `JSON.parse` (pure data), sign what you round-trip through the client, and validate every field you read back.

# CWE-122
applicability: limited
context: WebAssembly string passing

## Vulnerable
```js
const { memory, alloc } = wasmInstance.exports;

function passString(str) {
>>>   const ptr = alloc(str.length);                    // counts UTF-16 code units
  const bytes = new TextEncoder().encode(str);          // UTF-8: up to 3 bytes per unit
>>>   new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
  return [ptr, bytes.length];
}
```

## Secure
```js
const { memory, alloc } = wasmInstance.exports;

function passString(str) {
  const bytes = new TextEncoder().encode(str);
+++   const ptr = alloc(bytes.length);                  // size from the encoded bytes
  new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
  return [ptr, bytes.length];
}
```

## Why
`str.length` counts UTF-16 code units, but UTF-8 needs up to 3 bytes for each. `"héllo"` is 5 units but 6 bytes, so every non-ASCII string overflows the WASM heap allocation into the next object.

## Fix
Compute the allocation size from the data you'll actually write. This exact bug class appears in hand-written WASM glue code.

# CWE-863
applicability: native
context: Express + jsonwebtoken

## Vulnerable
```js
import jwt from "jsonwebtoken";

app.post("/admin/promote", async (req, res) => {
  const token = req.headers.authorization?.replace("Bearer ", "");
>>>   const claims = jwt.decode(token);              // decodes, does NOT verify
>>>   if (claims?.role !== "admin") return res.sendStatus(403);
  await db.users.update(req.body.userId, { role: "admin" });
  res.sendStatus(204);
});
```

## Secure
```js
import jwt from "jsonwebtoken";

app.post("/admin/promote", async (req, res) => {
  const token = req.headers.authorization?.replace("Bearer ", "") ?? "";
  let claims;
  try {
+++     claims = jwt.verify(token, PUBLIC_KEY, {
+++       algorithms: ["RS256"], issuer: "https://auth.example.com", audience: "admin-api",
+++     });
  } catch {
    return res.sendStatus(401);
  }
  if (claims.role !== "admin") return res.sendStatus(403);
  await db.users.update(req.body.userId, { role: "admin" });
  res.sendStatus(204);
});
```

## Why
The check exists but trusts unverified data: anyone can craft a token with `"role": "admin"` because `jwt.decode` never checks the signature.

## Fix
Use `jwt.verify` with a pinned algorithm, issuer and audience, then authorize based on the verified claims.

# CWE-20
applicability: native
context: Express + zod

## Vulnerable
```js
app.post("/cart/add", requireLogin, async (req, res) => {
  const product = await db.products.findById(req.body.productId);
>>>   const quantity = Number(req.body.quantity);
  await cart.add(req.user.id, product, quantity, product.price * quantity);
  res.redirect("/cart");
});
```

## Secure
```js
import { z } from "zod";

+++ const AddToCart = z.object({
+++   productId: z.string().uuid(),
+++   quantity: z.coerce.number().int().min(1).max(100),
+++ });

app.post("/cart/add", requireLogin, async (req, res) => {
+++   const parsed = AddToCart.safeParse(req.body);
+++   if (!parsed.success) return res.status(400).json(parsed.error.flatten());
  const { productId, quantity } = parsed.data;
  const product = await db.products.findById(productId);
  if (!product) return res.sendStatus(404);
  await cart.add(req.user.id, product, quantity, product.price * quantity);
  res.redirect("/cart");
});
```

## Why
`Number()` accepts `-3`, `0.5`, `1e9` and returns `NaN` for junk. Negative quantities produce negative totals; `NaN` poisons every calculation after it.

## Fix
Validate shape, type and business ranges with a schema at the trust boundary and only work with the parsed result.

# CWE-284
applicability: native
context: Express "trust proxy"

## Vulnerable
```js
>>> app.set("trust proxy", true);        // trusts X-Forwarded-For from anyone

app.get("/admin/metrics", (req, res) => {
>>>   if (req.ip !== "127.0.0.1") return res.sendStatus(403);
  res.json(collectMetrics());
});
```

## Secure
```js
+++ app.set("trust proxy", 1);           // exactly one trusted proxy hop in front of us

app.get("/admin/metrics", requireLogin, (req, res) => {
+++   if (!req.user.roles.includes("ops")) return res.sendStatus(403);
  res.json(collectMetrics());
});
```

## Why
With `trust proxy: true`, `req.ip` comes from the left-most `X-Forwarded-For` value — which the client sends. `X-Forwarded-For: 127.0.0.1` unlocks the admin endpoint.

## Fix
Trust only the proxies you actually run, and protect admin features with authentication and roles, not source IPs.

# CWE-200
applicability: native
context: Express

## Vulnerable
```js
app.get("/api/me", requireLogin, async (req, res) => {
  const user = await db.users.findById(req.user.id);
>>>   res.json(user);                     // includes passwordHash, resetToken, ...
});

app.use((err, req, res, next) => {
>>>   res.status(500).json({ message: err.message, stack: err.stack });
});
```

## Secure
```js
import crypto from "node:crypto";

app.disable("x-powered-by");

app.get("/api/me", requireLogin, async (req, res) => {
  const user = await db.users.findById(req.user.id);
+++   res.json({ id: user.id, name: user.name, email: user.email });
});

app.use((err, req, res, next) => {
  const ref = crypto.randomUUID();
  logger.error({ ref, err });                         // full details server-side only
+++   res.status(500).json({ message: "Internal error", ref });
});
```

## Why
Returning the raw database document leaks password hashes and reset tokens. Stack traces reveal file paths, dependency versions and code structure.

## Fix
Build responses from an explicit allow-list of fields (a DTO or serializer). Return generic errors with a reference ID and keep details in logs.

# CWE-306
applicability: native
context: Express

## Vulnerable
```js
app.post("/internal/reset-config", async (req, res) => {
>>>   await config.resetToDefaults();
  res.send("ok");
});
```

## Secure
```js
const PUBLIC_PATHS = new Set(["/login", "/health"]);

// Deny by default: every route requires a session unless explicitly public
+++ app.use((req, res, next) =>
+++   PUBLIC_PATHS.has(req.path) || req.session?.userId ? next() : res.sendStatus(401));

app.post("/internal/reset-config", requireRole("admin"), async (req, res) => {
  await config.resetToDefaults();
  res.send("ok");
});
```

## Why
The route has no authentication at all. Hidden or "internal" URLs get discovered through JS bundles, logs and scanners.

## Fix
Install authentication globally with an explicit allow-list of public paths, so a forgotten check fails closed. Then authorize the specific action.

# CWE-918
applicability: native
context: Express + fetch

## Vulnerable
```js
app.post("/preview", express.json(), async (req, res) => {
>>>   const page = await fetch(req.body.url);
  res.json({ title: extractTitle(await page.text()) });
});
```

## Secure
```js
import dns from "node:dns/promises";
import ipaddr from "ipaddr.js";

async function isPublicUrl(raw) {
  try {
    const url = new URL(raw);
    if (!["http:", "https:"].includes(url.protocol)) return false;
    const addrs = await dns.lookup(url.hostname, { all: true });
+++     return addrs.every(({ address }) => ipaddr.process(address).range() === "unicast");
  } catch {
    return false;
  }
}

app.post("/preview", express.json(), async (req, res) => {
+++   if (!(await isPublicUrl(req.body.url))) return res.sendStatus(400);
+++   const page = await fetch(req.body.url, { redirect: "manual", signal: AbortSignal.timeout(5000) });
  res.json({ title: extractTitle(await page.text()) });
});
```

## Why
The server will fetch `http://169.254.169.254/...` (cloud credentials), `http://localhost:9200/` or any internal host on the attacker's behalf.

## Fix
Allow only http(s), resolve the hostname and reject loopback/private/link-local ranges (`range() === "unicast"` means public), and don't follow redirects blindly. To defeat DNS rebinding completely, pin the connection to the validated IP or use an egress proxy.

# CWE-77
applicability: native
context: child_process.execFile (argument injection)

## Vulnerable
```js
import { execFile } from "node:child_process";

app.post("/import", express.json(), (req, res) => {
  const dest = fs.mkdtempSync("/tmp/import-");
>>>   execFile("git", ["clone", req.body.repoUrl, dest], (err) => {
    res.json({ ok: !err });
  });
});
```

## Secure
```js
import { execFile } from "node:child_process";

const REPO_URL = /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+(\.git)?$/;

app.post("/import", express.json(), (req, res) => {
  const repoUrl = String(req.body.repoUrl ?? "");
+++   if (!REPO_URL.test(repoUrl)) return res.sendStatus(400);
  const dest = fs.mkdtempSync("/tmp/import-");
+++   execFile("git", ["clone", "--", repoUrl, dest], { timeout: 120_000 }, (err) => {
    res.json({ ok: !err });
  });
});
```

## Why
There's no shell, but git parses its own options: `repoUrl = "--upload-pack=touch /tmp/pwned"` makes git run a command. That's argument injection.

## Fix
Allow-list the value's format and use `--` so git treats it as a positional argument.

# CWE-639
applicability: native
context: Express + Mongoose

## Vulnerable
```js
app.get("/invoices/:id", requireLogin, async (req, res) => {
>>>   const invoice = await Invoice.findById(req.params.id);
  if (!invoice) return res.sendStatus(404);
  res.json(invoice);
});
```

## Secure
```js
app.get("/invoices/:id", requireLogin, async (req, res) => {
+++   const invoice = await Invoice.findOne({ _id: req.params.id, ownerId: req.user.id });
  if (!invoice) return res.sendStatus(404);
  res.json(invoice);
});
```

## Why
Any logged-in user can read any invoice by swapping the ID in the URL. ObjectIds look random but are partly sequential and leak in URLs, logs and emails.

## Fix
Include the owner (or tenant) in every lookup, update and delete so the database only returns records the user may access.

# CWE-770
applicability: native
context: Express + express-rate-limit

## Vulnerable
```js
app.use(express.json({ limit: "50mb" }));

app.get("/api/items", async (req, res) => {
>>>   const limit = Number(req.query.limit ?? 50);
  res.json(await Item.find().limit(limit));
});
```

## Secure
```js
import rateLimit from "express-rate-limit";

+++ app.use(express.json({ limit: "100kb" }));
+++ app.use("/api/", rateLimit({ windowMs: 60_000, limit: 120 }));

const MAX_PAGE = 100;

app.get("/api/items", async (req, res) => {
+++   const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), MAX_PAGE);
  const page = Math.max(parseInt(req.query.page, 10) || 0, 0);
  res.json(await Item.find().sort({ _id: 1 }).skip(page * limit).limit(limit));
});
```

## Why
`?limit=0` (no limit in MongoDB!) or `?limit=10000000` loads the entire collection into memory. A 50 MB JSON body limit lets a handful of requests exhaust RAM.

## Fix
Clamp every user-influenced size, keep body limits small, paginate, and rate-limit the API.

# CWE-798
applicability: native
context: Express, jsonwebtoken, Stripe

## Vulnerable
```javascript
import express from "express";
import jwt from "jsonwebtoken";
import Stripe from "stripe";

>>> const stripe = new Stripe("sk_live_EXAMPLE_not_a_real_key");
>>> const JWT_SECRET = process.env.JWT_SECRET || "dev-secret";

const app = express();
app.post("/login", async (req, res) => {
  const user = await checkLogin(req.body);
  res.json({ token: jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET) });
});
```

## Secure
```javascript
import express from "express";
import jwt from "jsonwebtoken";
import Stripe from "stripe";

+++ const { STRIPE_SECRET_KEY, JWT_SECRET } = process.env;
+++ if (!STRIPE_SECRET_KEY || !JWT_SECRET) {
+++   throw new Error("Missing STRIPE_SECRET_KEY or JWT_SECRET"); // fail closed, no defaults
+++ }
const stripe = new Stripe(STRIPE_SECRET_KEY);

const app = express();
app.post("/login", async (req, res) => {
  const user = await checkLogin(req.body);
  res.json({ token: jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET) });
});
```

## Why
The live Stripe key is in the source, so anyone who reads the repo can issue refunds or read customer data. The JWT secret looks safe, but if `JWT_SECRET` is ever unset in production, tokens are signed with `"dev-secret"`, which is printed right there: an attacker can mint `{"role": "admin"}` tokens. And if this file is ever bundled for the browser, every visitor gets both secrets.

## Fix
Secrets are read only from the environment (filled from a secrets manager or the platform's secret store), and the process crashes at startup if they are missing. Keep `.env` files in `.gitignore` and run a scanner such as gitleaks in CI. (When this lesson was written, GitHub push protection rejected the first draft because the sample key looked real enough. That is exactly the safety net you want.)

# CWE-915
applicability: native
context: Express + Mongoose

## Vulnerable
```javascript
app.patch("/api/me", requireLogin, async (req, res) => {
>>>   const user = await User.findByIdAndUpdate(req.user.id, req.body, {
    new: true,
    runValidators: true,
  });
  res.json(user);
});
```

## Secure
```javascript
app.patch("/api/me", requireLogin, async (req, res) => {
+++   const { displayName, bio, avatarUrl } = req.body;          // allowlist
+++   const update = Object.fromEntries(
+++     Object.entries({ displayName, bio, avatarUrl }).filter(([, v]) => v !== undefined)
+++   );
  const user = await User.findByIdAndUpdate(req.user.id, { $set: update }, {
    new: true,
    runValidators: true,
  });
  res.json({ displayName: user.displayName, bio: user.bio, avatarUrl: user.avatarUrl });
});
```

## Why
`req.body` goes straight into the update, so the attacker chooses which fields change: `{"role": "admin"}`, `{"emailVerified": true}`, or even operators such as `{"$set": {"credits": 99999}}`. `runValidators` only checks that the *values* are valid for each field, not whether this user may change that field.

## Fix
Only the three profile fields are picked out of the body; any other key is ignored. The response is also trimmed to those fields, so it no longer reveals names like `role` for an attacker to try. Mongoose's `strict` mode doesn't help here, because `role` is a real field in the schema.
