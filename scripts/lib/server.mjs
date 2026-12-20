// A minimal static file server for the repository root, the way GitHub Pages serves it.
// Used by scripts/serve.mjs (local preview) and scripts/smoke.mjs (render smoke test), so both see
// the site the same way. No dependencies; it only reads files and never serves anything outside ROOT.

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { ROOT } from "./project.mjs";

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".md": "text/plain; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

// Starts the server and resolves to { server, url } once it listens. Port 0 picks a free port.
export async function startServer({ port = 0, host = "127.0.0.1", root = ROOT } = {}) {
  const server = http.createServer((req, res) => {
    let rel;
    try {
      rel = decodeURIComponent(new URL(req.url, "http://x").pathname).replace(/^\/+/, "");
    } catch {
      res.writeHead(400).end();
      return;
    }
    let file = path.join(root, rel);
    if (fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file, "index.html");
    if (!(file === root || file.startsWith(root + path.sep)) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Not found\n");
      return;
    }
    res.writeHead(200, { "content-type": TYPES[path.extname(file)] || "application/octet-stream" });
    if (req.method === "HEAD") res.end();
    else fs.createReadStream(file).pipe(res);
  });
  await new Promise((ok, fail) => {
    server.once("error", fail);
    server.listen(port, host, ok);
  });
  const shown = host === "0.0.0.0" || host === "::" ? "localhost" : host;
  return { server, url: `http://${shown}:${server.address().port}/` };
}
