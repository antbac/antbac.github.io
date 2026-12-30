<!--
Sources for the incident in Impact (CVE-2018-9206, jQuery File Upload):
- https://openwall.com/lists/oss-security/2018/10/11/2 (Larry Cashdollar's disclosure, exploited in the wild)
- https://www.theregister.com/2018/10/22/jquery_file_flaw
- https://www.darkreading.com/application-security/apache-access-vulnerability-could-affect-thousands-of-applications
- https://www.sonicwall.com/blog/jquery-plugin-vulnerability-actively-exploited-for-few-years (fixed in 9.22.1)
CWE entry:
- https://cwe.mitre.org/data/definitions/434.html
-->
# CWE-434
order: 12
name: Unrestricted Upload of File with Dangerous Type
short: Unrestricted File Upload
category: Files & Data

## Summary
An upload form is the one place where you invite strangers to put files on your server. The weakness is letting them choose *what kind* of file it is and *where* it ends up. A profile-picture form that saves `request.files["avatar"]` under its original name into a folder the web server serves is a door with a "photos only" sign and no lock.

Here's how it goes wrong. On a PHP server, the attacker uploads `cat.php` containing `<?php system($_GET["c"]); ?>`, then visits `https://app.example/uploads/cat.php?c=id`. The server sees a `.php` file in a served folder, runs it, and the attacker now has a web shell. On a server that doesn't run scripts, they upload `cat.html` (or an SVG with a `<script>` inside) instead: it's served from your domain, so its JavaScript runs with your users' cookies and sessions. The original file name is attacker input too, so `../../app/config.py` can overwrite your own code.

The checks people reach for first are the ones that fail. The `Content-Type: image/png` header and the "Choose file" dialog's filter are set by the client, so the attacker just types whatever they like. Checking that the name *contains* `.png` lets `cat.png.php` through.

## Impact
Remote code execution when the server runs uploaded scripts (`.php`, `.jsp`, `.aspx`), which usually means the whole server and its database credentials. Where scripts don't run, you still get stored XSS from HTML and SVG files served on your own domain, malware hosting under your trusted name, overwritten files via the file name, and full disks from huge uploads.

A real case: jQuery File Upload, a popular widget whose PHP handler saved files into a served folder, relied on an `.htaccess` file in that folder to stop uploaded `.php` files from running. But Apache 2.3.9, released in 2010, stopped reading `.htaccess` files by default, so on servers with the new default that safety net was silently ignored. When Akamai's Larry Cashdollar reported it in October 2018 (CVE-2018-9206), attackers were already uploading web shells through it, and the code had been copied into thousands of other projects. The fix in version 9.22.1 was to accept only image files by default. The lesson: a protection you can't see working may not be working.

## Prevention
- Decide the file type on the server: allow-list a few extensions you need (`.png`, `.jpg`, `.pdf`), check the file's content (magic bytes) matches, and ignore the client's `Content-Type`. Take the extension from the *end* of the name and compare it exactly.
- Generate your own random file name (and add the allowed extension yourself); never store a file under the name the user sent.
- Store uploads outside the web root, or in object storage, so nothing the server executes or serves directly can come from a user.
- Serve uploads through a route that sets a safe `Content-Type`, `X-Content-Type-Options: nosniff` and, for anything that isn't an image you display, `Content-Disposition: attachment`. A separate domain for user content (like `usercontent.example`) keeps any HTML that slips through away from your cookies.
- For images, re-encode them (resize or re-save with an image library): this drops anything hidden in metadata or tacked onto the end of a "valid" picture.
- Limit the size and number of files per request, so uploads can't fill the disk.

## Quiz
Q: The upload handler rejects the request unless `Content-Type` is `image/png`. Is that enough?
- [ ] Yes, browsers set that header from the real file content
- [ ] Yes, as long as the site uses HTTPS
- [x] No, the client chooses that header and can send any value with any file
- [ ] No, but checking that the file name contains `.png` would be
> Browsers guess the header from the extension, and attackers don't use a browser anyway: one `curl -F "avatar=@shell.php;type=image/png"` does it. HTTPS protects the request in transit, not from the person sending it. "Contains `.png`" lets `shell.png.php` through. Decide the type on the server from an allow-listed extension and the file's actual bytes.

Q: Why store uploads outside the web root?
- [x] So that even a dangerous file that slips past the checks can't be requested and run as code by the web server
- [ ] Because files outside the web root are encrypted automatically
- [ ] To stop users from uploading large files
- [ ] It doesn't matter if you check the extension carefully
> Defence in depth: validation can have gaps (a new extension your server executes, a parser trick), but a file the web server never serves can't become a web shell. Location does nothing for encryption or size; you need separate limits for that. jQuery File Upload's `.htaccess` guard shows why one layer isn't enough.

Q: A developer keeps the user's file name "so people recognise their files", but checks it ends in `.jpg`. What can still go wrong?
- [ ] Nothing, the extension check covers it
- [ ] Only that two users might upload files with the same name
- [x] The name can contain `../` to write outside the upload folder, and it can collide with or overwrite other users' files
> The extension check doesn't stop `../../static/index.jpg` from replacing a file elsewhere, or `avatar.jpg` from overwriting another user's upload. Collisions are a real problem, but not the only one. Store files under a random name, and keep the original name in the database if you want to show it.

Q: An upload passes the magic-bytes check: it really starts with a valid JPEG header. Which extra step removes a script hidden inside the image?
- [ ] Checking the `Content-Type` header as well
- [ ] Renaming the file to `.jpeg`
- [ ] Scanning the file name for the word "php"
- [x] Re-encoding the image with an image library before storing it
> A "polyglot" file can be a valid JPEG *and* carry PHP or HTML in its metadata or after the image data, so a header check alone won't catch it. Re-encoding produces fresh pixels and drops everything else. The header is client-controlled, renaming changes nothing inside the file, and name filters miss the content entirely.
