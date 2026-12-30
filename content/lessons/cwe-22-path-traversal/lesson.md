<!--
  Sources for the incident in Impact (CVE-2021-41773 / CVE-2021-42013, Apache HTTP Server):
  https://nvd.nist.gov/vuln/detail/CVE-2021-41773 (2.4.49 only; files outside "require all denied"; CGI -> RCE; known exploited)
  https://nvd.nist.gov/vuln/detail/CVE-2021-42013 (2.4.50 fix incomplete; fixed in 2.4.51)
  https://isc.sans.edu/diary/27908 (/icons/.%2e/%2e%2e/... payload)
  https://www.rapid7.com/blog/post/2021/10/06/apache-http-server-cve-2021-41773-exploited-in-the-wild/
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog (both CVEs listed, added 2021-11-03)
  CWE entry:
  https://cwe.mitre.org/data/definitions/22.html
-->
# CWE-22
order: 6
name: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
short: Path Traversal
category: Files & Data
playground: path

## Summary
The program builds a file path from user input and trusts it to stay inside one folder. It doesn't. `..` means "go up one directory", and the operating system follows it as cheerfully as a sat-nav follows "turn left" into a lake. Ask for `../` enough times and you're at the root of the disk, free to walk back down into any folder you like.

A walk-through: an invoice download page fetches `https://shop.example/download?file=invoice-1042.pdf` and the server reads `/srv/app/files/` + `invoice-1042.pdf`. The attacker changes the URL to `?file=../../../etc/passwd`. The server reads `/srv/app/files/../../../etc/passwd`, which the operating system tidies up to plain `/etc/passwd`, and sends it back as a "PDF". Swap in `../.env` or `../config/database.yml` and out come the app's secrets. In many languages there's an even shorter route: joining a base directory with an *absolute* path throws the base away, so in Python `os.path.join("/srv/app/files", "/etc/passwd")` is just `/etc/passwd`.

The tempting fix is to delete `../` from the input. It loses the arms race. `....//` becomes `../` after one pass of removal. `%2e%2e%2f` is `../` after URL decoding, and decoding twice opens the door to `%252e`. Windows also accepts `..\`. There are absolute paths, symlinks, and Unicode look-alikes. Instead of guessing every spelling of "up", work out where the path *actually* lands and check that.

## Impact
Reading any file the server process can read: configuration files with database passwords, API keys, private keys, source code, other users' uploads. Writing is worse. If the path is used to save a file (an upload, an export, an unpacked ZIP), the attacker can overwrite configuration, drop a script into a folder the server runs, or add their key to `~/.ssh/authorized_keys`, which often ends in code execution.

A real incident: **CVE-2021-41773** in Apache HTTP Server 2.4.49. A change to how Apache normalized paths stopped catching dots that were URL-encoded, so a request like `/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd` walked out of the web root. Any file not protected by the usual `Require all denied` setting could be read, and where CGI scripts were enabled it went as far as running commands on the server. Apache's own advisory noted it was already being exploited in the wild when the fix shipped. The fix in 2.4.50 was itself incomplete (double-encoding still worked: CVE-2021-42013), so administrators had to patch again to 2.4.51. Even one of the most widely used web servers on the planet got the "just block `../`" game wrong twice in a row.

## Prevention
- Don't take paths from users at all if you can avoid it. Give each file an ID (`/download?id=1042`), look up the real file name on the server, and check that this user may see it.
- If you must accept a name, resolve the full path first (collapse `..`, follow symlinks), then check the result is still inside the resolved base directory. Check the final path, not the input.
- Compare whole path components, not raw strings. A prefix check for `/srv/files` also accepts `/srv/files-old/secret`, so use a proper "is inside" function or add the trailing separator first.
- Know your resolve function. Some only rewrite the text (`path.resolve` in Node, `Path.GetFullPath` in .NET) and don't follow symlinks; use `realpath` (or your language's equivalent) if links inside the folder could point outside it.
- When only a plain file name makes sense, reject anything with a `/`, `\`, `..` or a leading drive letter outright, and decode the input exactly once before you check it.
- When unpacking archives, check each entry's path the same way (the "Zip Slip" bug is path traversal via file names inside a ZIP).
- Run the service with least privilege, so even a successful traversal finds little worth reading.

## Quiz
Q: The code runs `name = name.replace("../", "")` before opening the file. The attacker sends `....//....//etc/passwd`. What happens?
- [ ] The request fails, because every `../` has been removed
- [x] Removing `../` from `....//` leaves `../`, so the cleaned name is `../../etc/passwd` and the file is read
- [ ] It's safe as long as the replace runs in a loop until nothing changes
- [ ] The operating system rejects four dots in a row, so the path is invalid
> The filter cuts out the middle of `....//` and the two halves join up into a fresh `../`. Looping until nothing changes fixes that particular trick, but still misses absolute paths (`/etc/passwd`), Windows `..\`, URL-encoded dots and symlinks. Stop editing the input; resolve the final path and check where it lands.

Q: Base directory is `/srv/files`. The check is `resolved_path.startswith("/srv/files")`. Which request gets through?
- [ ] `../etc/passwd`, because `startswith` ignores `..`
- [ ] None: the path is resolved first, so the check is correct
- [ ] Only requests containing URL-encoded characters
- [x] `../files-backup/db.sql`, which resolves to `/srv/files-backup/db.sql` and still starts with `/srv/files`
> Resolving is the right first step, and it does turn `../etc/passwd` into `/etc/passwd`, which the check rejects. But a raw string prefix also matches the sibling folder `/srv/files-backup`. Compare whole path components (`Path.is_relative_to` in Python, or check `base + "/"` as the prefix) so only paths really inside the folder pass.

Q: Your Node app does `path.resolve(BASE, name)` and checks the result is inside `BASE`. An uploaded folder inside `BASE` contains a symlink `logs -> /var/log`. Is `name = "uploads/logs/auth.log"` blocked?
- [ ] Yes, `path.resolve` follows the symlink and sees `/var/log/auth.log`
- [ ] Yes, Node refuses to open files through symlinks by default
- [x] No, `path.resolve` only works on the text of the path, so the check sees a path inside `BASE` while the file system follows the link to `/var/log`
- [ ] No, but only on Windows
> `path.resolve` never touches the disk; it just tidies up the string. The check passes, and then opening the file follows the symlink out of the folder. Use `fs.realpath` (or `realpath` in C, `Path.resolve()` in Python, which does follow links) before the containment check, and don't let users create symlinks inside the served folder in the first place.
