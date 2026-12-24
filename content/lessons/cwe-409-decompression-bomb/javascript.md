# CWE-409
applicability: native
context: Express + multer, importing a .json.gz backup

## Vulnerable
```javascript
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024 } });

app.post("/api/projects/import", requireUser, upload.single("backup"), (req, res) => {
>>>   const json = zlib.gunzipSync(req.file.buffer);
  const project = projects.importFor(req.user.id, JSON.parse(json));
  res.status(201).json({ id: project.id });
});
```

## Secure
```javascript
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024 } });
const MAX_JSON = 20 * 1024 * 1024;

app.post("/api/projects/import", requireUser, upload.single("backup"), (req, res) => {
  let json;
  try {
+++     json = zlib.gunzipSync(req.file.buffer, { maxOutputLength: MAX_JSON });
  } catch (err) {
+++     if (err.code === "ERR_BUFFER_TOO_LARGE") return res.status(413).json({ error: "backup too large" });
    return res.status(400).json({ error: "not a gzip file" });
  }
  const project = projects.importFor(req.user.id, JSON.parse(json));
  res.status(201).json({ id: project.id });
});
```

## Why
The 5 MB upload limit applies to the compressed file. Five megabytes of gzip can hold about 5 GB of data, and `gunzipSync` tries to build all of it as one `Buffer` while blocking Node's only event-loop thread. Every other request waits, and then the process runs out of memory.

## Fix
`maxOutputLength` (Node 14.10 and later) makes zlib stop and throw a `RangeError` with code `ERR_BUFFER_TOO_LARGE` as soon as the output would pass the limit, so at most `MAX_JSON` bytes are ever produced. The limit is chosen for what a real backup needs, not for what the upload limit happens to be. For large files, use the streaming `zlib.createGunzip()` and count the bytes as they arrive instead of the synchronous call.
