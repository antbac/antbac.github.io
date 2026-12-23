<!--
  Sources:
  https://cwe.mitre.org/data/definitions/59.html (Improper Link Resolution Before File Access ('Link Following'))
  https://github.com/advisories/GHSA-g925-f788-4jh7 (Weblate before 5.15.1, CVE-2025-68279: "read arbitrary files from the server
    file system using crafted symbolic links in the repository"; CVSS 3.1 7.7, PR:L, published 2025-12-18; CWE-22 + CWE-59)
  https://github.com/advisories/GHSA-hv99-mxm5-q397 (Weblate before 5.17, CVE-2026-34242: "The ZIP download feature didn't verify
    downloaded file and it could follow symlinks outside the repository"; published 2026-04-15)
  https://github.com/advisories/GHSA-fgxq-v8xw-qj95 (Wiki.js 3.0.0 before 3.3.1, CVE-2026-150511: Git storage module; a committed
    symlink to ../.git lets an asset write overwrite .git/config with a core.fsmonitor command; published 2026-12-12)
  https://github.com/advisories?query=cwe%3A59 (over a thousand CWE-59 advisories; December 2026 alone: libgit2, Incus, PDM,
    DeepWiki-Open, Exarch archive extraction, Gortex indexer)
  Werkzeug 3.1.9 werkzeug/security.py, safe_join docstring: "This only considers the path name, it does not validate if it does
    or does not exist, if it is a symlink ... It's up to the application to ensure that the contents of directory can be trusted."
    send_from_directory uses safe_join.
  send 1.x index.js (used by Express res.sendFile): rejects ".." segments with UP_PATH_REGEXP, then fs.stat (follows links).
  Go os.Root docs (go doc os.Root, Go 1.24+): "Methods on Root will follow symbolic links, but symbolic links may not reference a
    location outside the root. Symbolic links must not be absolute."
  openat2(2) man page: RESOLVE_BENEATH, RESOLVE_IN_ROOT, RESOLVE_NO_SYMLINKS (Linux 5.6+).
  https://docs.kernel.org/admin-guide/sysctl/fs.html (protected_symlinks: links in sticky world-writable directories such as /tmp
    are only followed when the follower or the directory owner owns the link)
-->
# CWE-59
order: 47
name: Improper Link Resolution Before File Access ('Link Following')
short: Symlink Following
category: Files & Data

## Summary
A **symbolic link** (symlink) is a small file whose content is just a path, such as `/etc/passwd`. When a program opens it, the operating system quietly opens the file at that path instead. Link following happens when your code checks a path, decides it is safe, and then opens it, but one of the path's parts is a link an attacker controls. The check looked at the text; the open went somewhere else.

This is the gap the *Path Traversal* lesson leaves open. Blocking `..` and absolute paths only checks the text of the name. Nothing in `docs/readme.md` looks dangerous, but if `docs` or `readme.md` in your folder is a link, the file you open can be anywhere on the disk.

A walk-through: a documentation-preview service lets users push a Git repository and then browse `/projects/42/raw?path=docs/readme.md`. The handler rejects `..` and leading `/`, then serves `/srv/workspaces/42/docs/readme.md`. An attacker commits a symlink: `ln -s /srv/app/.env docs/readme.md` (a relative target such as `../../../app/.env` works too). Git stores and checks out symlinks like any other file. The path passes every text check, and the server sends back its own configuration file, including the database password and API keys. Repositories, uploaded ZIP and TAR archives, extracted packages and AI-agent workspaces can all contain links, so anything that lets a user put files in a directory also lets them put links there.

The second classic form is about writes. A program running with high privileges (root, SYSTEM, a backup agent) writes to a fixed path in a directory a less privileged user can also write to. That user replaces the file with a link to `/etc/sudoers` or `/root/.ssh/authorized_keys`, and the privileged program overwrites that file for them. Many local privilege-escalation bugs work this way.

## Impact
On the read side, the attacker can read any file the server process can read: configuration and `.env` files, private keys, cloud credentials, `/proc/self/environ`, other tenants' data. Weblate was hit twice. Before 5.15.1, crafted symlinks in a translation repository let a user who could get Weblate to use that repository read arbitrary files from the server (CVE-2025-68279; the advisory rates it as needing only low privileges). After that fix, the ZIP download feature still followed symlinks outside the repository until 5.17 (CVE-2026-34242). One code path was checked and another was not.

On the write side, the attacker can overwrite or create files outside the intended directory, and that often leads to code execution. In Wiki.js 3.x before 3.3.1 (CVE-2026-150511), a user with write access to the Git storage repository could commit a symlink pointing at `../.git`. The next asset write went through the link and replaced `.git/config` with a `core.fsmonitor` command, which Git then ran as the Wiki.js process. When the process that follows the link runs as root, the same trick turns a low-privileged account into root.

## Prevention
- Check the path the operating system will actually open, not the text you were given. Resolve every symlink first (`realpath`, Python `Path.resolve()`, Java `toRealPath()`, Node `fs.realpath`), then check that the result is still inside the resolved base directory, comparing whole path components.
- Better, let the OS do the confinement while it opens the file, so there is no gap between check and use: Go 1.24+ `os.Root`, Linux `openat2()` with `RESOLVE_BENEATH` or `RESOLVE_IN_ROOT`. A resolve-then-open check can still be raced if the attacker can swap a link between the two steps.
- Know which helpers only check text. Werkzeug's `safe_join` (behind Flask's `send_from_directory`), Express `res.sendFile` with `root`, Go `filepath.IsLocal`, .NET `Path.GetFullPath` and Java `normalize()` only work on the text: they reject or collapse `..`, but the open still follows any link in the path.
- Check every code path that touches user files: preview, download, ZIP export, search indexing, thumbnailing, backup. Weblate fixed the preview and then needed a second fix for ZIP download. A shared helper used by all of them avoids this.
- When you unpack archives or check out repositories, reject or drop symlink entries if the feature doesn't need them, or at least reject links whose target leaves the destination directory. Extract into a fresh directory that only your process can write to.
- Privileged programs should never create or write files with fixed names in directories that other users can write to. Use a private directory (mode `0700`), create new files exclusively (`O_CREAT | O_EXCL`, .NET `FileMode.CreateNew`, Python `"x"` mode), which fails instead of following a link, or drop privileges first. Exclusive creation only protects the last part of the path: a link in a parent directory is still followed, so every directory above the file must be unwritable by other users too.
- Keep OS hardening on: Linux's `fs.protected_symlinks=1` (the default on most distributions) blocks the classic `/tmp` attack, but only in sticky world-writable directories, so it doesn't protect your own shared folders. Run file-handling services as an unprivileged user so a followed link reaches less.

## Quiz
Q: A handler rejects any `path` containing `..` or starting with `/`, then serves `/srv/workspaces/42/` plus the path. How can a user who can push to that workspace still read `/etc/passwd`?
- [ ] By URL-encoding the slashes as `%2F`
- [x] By committing `docs/readme.md` as a symlink to `/etc/passwd` and requesting `?path=docs/readme.md`
- [ ] By requesting a very long path so the check is skipped
> The request path is completely innocent. The check only looked at text, but the operating system follows the link when the file is opened, so the server reads whatever the link points to.

Q: Which check actually confines the file to the workspace?
- [ ] `os.path.normpath(path)` doesn't start with `..`
- [ ] The joined path starts with the workspace path after `Path.GetFullPath` or `path.resolve`
- [x] The path after resolving every symlink (`realpath`, `toRealPath()`, `Path.resolve()`) is inside the resolved workspace
> `normpath`, `GetFullPath` and Node's `path.resolve` only rewrite text. Only a function that asks the file system to follow each link tells you where the open will really go.

Q: Why is "resolve, check, then open" still weaker than Go's `os.Root` or Linux `openat2()` with `RESOLVE_BENEATH`?
- [ ] Resolving symlinks is too slow for web requests
- [x] An attacker who can change the directory can swap a link between the check and the open (TOCTOU)
- [ ] `realpath` doesn't work on Linux
> The check and the open are two separate system calls. `os.Root` and `openat2()` enforce the boundary while the kernel walks the path, so there is no moment to swap anything.

Q: Weblate fixed a symlink file read in 5.15.1, and then needed another fix in 5.17. What lesson does that teach?
- [ ] Symlink bugs can only be fixed by upgrading Python
- [ ] The first fix was correct, and the second CVE was a duplicate
- [x] Every feature that reads user-controlled files (preview, download, ZIP export) needs the same check, ideally through one shared helper
> The second bug was in the ZIP download feature, which built its archive from repository files without the new check and followed symlinks outside the repository.

Q: A root cron job writes `/var/log/myapp/summary.txt`, and the directory is owned by the `myapp` service user. What is the risk?
- [x] If `myapp` is compromised, it can make `summary.txt` a link to `/etc/shadow`, and root will overwrite that file
- [ ] None, because only root can create files in `/var/log`
- [ ] The log file can grow too large
> The directory's owner can delete and replace entries in it, including with a link. Root then follows that link. Create the file exclusively (`O_CREAT | O_EXCL`) after deleting the old one, write somewhere only root can write to, or run the job as `myapp`.
