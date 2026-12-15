# CWE-77
applicability: native
context: child_process.execFile (argument injection)

## Vulnerable
```javascript
import { execFile } from "node:child_process";

app.post("/import", express.json(), (req, res) => {
  const dest = fs.mkdtempSync("/tmp/import-");
>>>   execFile("git", ["clone", req.body.repoUrl, dest], (err) => {
    res.json({ ok: !err });
  });
});
```

## Secure
```javascript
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
There's no shell, but git parses its own options: `repoUrl = "--upload-pack=touch /tmp/pwned"` is read as an option naming a program for git to run. That's argument injection. In this exact call git then reads `dest` as the repository and stops, because the new empty directory isn't one, but the same option runs the named program as soon as git is given a local repository to clone from. Don't rely on argument order to save you: an option you didn't intend to pass is already the bug.

## Fix
Allow-list the value's format and use `--` so git treats it as a positional argument.
