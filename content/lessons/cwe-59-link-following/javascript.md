# CWE-59
applicability: native
context: Express serving files from a project's Git checkout

## Vulnerable
```javascript
import path from "node:path";

const WORKSPACES = "/srv/workspaces";

app.get("/projects/:id/raw", requireMember, (req, res) => {
  const root = path.join(WORKSPACES, String(req.project.id));
  // the root option rejects ".." (403) and keeps absolute paths under root
>>>   res.sendFile(String(req.query.path), { root });
});
```

## Secure
```javascript
import fs from "node:fs/promises";
import path from "node:path";

const WORKSPACES = "/srv/workspaces";

app.get("/projects/:id/raw", requireMember, async (req, res) => {
  const root = await fs.realpath(path.join(WORKSPACES, String(req.project.id)));
  let target;
  try {
+++     target = await fs.realpath(path.join(root, String(req.query.path))); // follows symlinks
  } catch {
    return res.sendStatus(404);
  }
+++   if (!target.startsWith(root + path.sep)) return res.sendStatus(404);
  res.sendFile(target);
});
```

## Why
The `root` option of `res.sendFile` only checks the text of the path for `..`, then opens the file, following any symlink. A member who commits `config.json` as a link to `/app/.env` and requests `?path=config.json` downloads the server's secrets.

## Fix
`fs.realpath` follows every link in the path and returns where the file really is; the prefix check (with a trailing separator) then confirms it is still inside the real workspace directory. Links that point to other files inside the workspace keep working.
