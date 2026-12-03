# CWE-22
order: 6
name: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
short: Path Traversal
category: Files & Data
playground: path

## Summary
A file path is built from user input, and sequences like `../` or absolute paths let the user escape the intended directory.

## Impact
Reading secrets (config files, keys, `/etc/passwd`), overwriting files, or achieving code execution by writing into executable locations.

## Prevention
- Prefer indirect references: map an ID to a filename on the server instead of accepting paths.
- If you must accept a name, canonicalize (resolve) the full path and verify it is still inside the base directory. Compare whole path components (or add a trailing separator before a prefix check), or `/srv/files-old` will pass a check for `/srv/files`.
- Reject absolute paths and path separators when only a simple file name is expected.
- Run with least privilege so the process can't read sensitive files anyway.

## Quiz
Q: Why is removing "../" from the input not enough?
- [ ] It is enough
- [x] Inputs like "....//" become "../" after one pass, and absolute paths or encodings bypass it
> Filtering is fragile. Resolve the final path and check it's inside the allowed directory.

Q: What's the robust check?
- [x] Resolve the full canonical path, then verify it is inside the canonical base directory, comparing whole path components
- [ ] Check that the name ends with ".txt"
- [ ] URL-decode the input once
> Canonicalization removes `..`, symlinks and redundant separators, so the containment check sees the real target. Compare components, not raw strings: a plain prefix check would let `/srv/files-old/x` pass for base `/srv/files`. Note that some "resolve" functions are purely textual (`path.resolve` in Node, `Path.GetFullPath` in .NET) and don't follow symlinks.
