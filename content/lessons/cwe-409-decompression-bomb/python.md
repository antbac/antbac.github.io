# CWE-409
applicability: native
context: Flask, gzip-encoded request bodies

## Vulnerable
```python
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB per request

@app.post("/api/telemetry")
def telemetry():
    raw = request.get_data()
    if request.headers.get("Content-Encoding") == "gzip":
>>>         raw = gzip.decompress(raw)
    store.save_events(json.loads(raw))
    return "", 202
```

## Secure
```python
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB per request
MAX_JSON = 10 * 1024 * 1024  # 10 MB after decompression

@app.post("/api/telemetry")
def telemetry():
    raw = request.get_data()
    if request.headers.get("Content-Encoding") == "gzip":
        d = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)  # gzip framing
+++         raw = d.decompress(raw, MAX_JSON + 1)
+++         if len(raw) > MAX_JSON:
+++             abort(413)
        if not d.eof:
            abort(400)
    store.save_events(json.loads(raw))
    return "", 202
```

## Why
`MAX_CONTENT_LENGTH` only limits the bytes on the wire. A 1 MB gzip body of zeros inflates to about 1 GB, and `gzip.decompress()` builds that whole result in memory before `json.loads` even starts. A few parallel requests are enough to kill the worker.

## Fix
`decompressobj().decompress(data, max_length)` stops producing output after `max_length` bytes and keeps the rest of the input in `unconsumed_tail`, so the server never holds more than `MAX_JSON + 1` bytes. More than that is refused with 413. `d.eof` is `False` when the stream was cut off early, which is a malformed body, not a big one.
