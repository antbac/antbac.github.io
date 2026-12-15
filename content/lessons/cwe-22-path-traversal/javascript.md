# CWE-22
applicability: native
context: Express + node:path

## Vulnerable
```javascript
import path from "node:path";

const BASE = "/srv/app/files";

app.get("/download", (req, res) => {
>>>   res.sendFile(path.join(BASE, String(req.query.file)));
});
```

## Secure
```javascript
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
