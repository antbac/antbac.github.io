# CWE-434
order: 12
name: Unrestricted Upload of File with Dangerous Type
short: Unrestricted File Upload
category: Files & Data

## Summary
Users can upload files of any type to a location where they're executed or served — e.g. a `.php` or `.jsp` file dropped into the web root.

## Impact
Remote code execution (web shells), stored XSS via HTML/SVG uploads, or malware distribution.

## Prevention
- Allow-list extensions *and* verify content (magic bytes); never trust the client's Content-Type.
- Generate your own random file names; never use the uploaded name for storage.
- Store uploads outside the web root (or in object storage) and serve them with `Content-Disposition: attachment` and a safe Content-Type.
- Enforce size limits.

## Quiz
Q: The server checks `Content-Type: image/png`. Is that enough?
- [ ] Yes
- [x] No — that header is chosen by the client and trivially forged
> Validate the extension against an allow-list and inspect the content; store with a server-generated name.

Q: Why store uploads outside the web root?
- [x] So the web server never executes or directly serves them as code
- [ ] To save disk space
> Even if a dangerous file slips through, it can't be requested and run.
