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
