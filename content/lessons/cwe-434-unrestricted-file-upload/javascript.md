# CWE-434
applicability: native
context: Express + multer

## Vulnerable
```javascript
import multer from "multer";

const storage = multer.diskStorage({
  destination: "public/uploads",                     // served by express.static("public")
>>>   filename: (req, file, cb) => cb(null, file.originalname),
});
const upload = multer({ storage });

app.post("/avatar", upload.single("avatar"), (req, res) => res.send("uploaded"));
```

## Secure
```javascript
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
