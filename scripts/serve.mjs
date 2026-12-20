#!/usr/bin/env node
// Local preview of the site, served from the repository root the way GitHub Pages serves it.
// No dependencies (a Node-only alternative to `python3 -m http.server 8000`):
//
//   node scripts/serve.mjs          serve on http://localhost:8000/
//   node scripts/serve.mjs 3000     serve on another port (0 picks a free one)
//
// It serves what is on disk: after editing content/, run `node scripts/build.mjs` and reload.
// Stop it with Ctrl+C. The server itself lives in scripts/lib/server.mjs (shared with smoke.mjs).

import { startServer } from "./lib/server.mjs";

const arg = process.argv[2];
const port = arg === undefined ? 8000 : Number(arg);
if (!Number.isInteger(port) || port < 0 || port > 65535) {
  console.error(`error: "${arg}" is not a port number. Usage: node scripts/serve.mjs [port]`);
  process.exit(2);
}

try {
  const { url } = await startServer({ port, host: "localhost" });
  console.log(`Serving the site at ${url} (lessons at ${url}#/cwe/89/python). Press Ctrl+C to stop.`);
} catch (e) {
  console.error(`error: could not start the server on port ${port}: ${e.code === "EADDRINUSE" ? "the port is in use; pass another one, e.g. node scripts/serve.mjs 8080" : e.message}`);
  process.exit(1);
}
