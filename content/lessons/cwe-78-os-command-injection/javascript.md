# CWE-78
applicability: native
context: Express + child_process

## Vulnerable
```javascript
import { exec } from "node:child_process";

app.get("/ping", (req, res) => {
>>>   exec(`ping -c 1 ${req.query.host}`, (err, stdout) => {
    res.type("text").send(stdout);
  });
});
```

## Secure
```javascript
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
