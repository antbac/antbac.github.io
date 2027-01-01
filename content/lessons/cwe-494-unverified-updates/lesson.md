<!--
  Sources:
  https://cwe.mitre.org/data/definitions/494.html (Download of Code Without Integrity Check)
  The web pages below could not be opened from the build environment; the facts were confirmed through search results. Where a source file, package or commit is named, it was read directly.
  Sources for the incidents in Impact:
  https://nvd.nist.gov/vuln/detail/CVE-2025-15556 (Notepad++ before 8.8.9: the WinGUp updater does not cryptographically verify update metadata and installers; in CISA's Known Exploited Vulnerabilities catalogue)
  https://notepad-plus-plus.org/news/v889-released (8.8.9 verifies signature and certificate of the installer and aborts the update otherwise) and https://notepad-plus-plus.org/news/v892-released/ (8.9.2 also verifies the signature of the XML that the update server returns); matching commits in https://github.com/notepad-plus-plus/wingup: ce003754 (installer) and ab872081 (XML)
  https://notepad-plus-plus.org/news/hijacked-incident-info-update/ (the developer's statement, quoting the hosting provider)
  https://www.helpnetsecurity.com/2026/02/02/2025-notepad-supply-chain-compromise/, https://www.theregister.com/2026/02/02/notepad_plusplus_intrusion/ and https://www.securityweek.com/notepad-supply-chain-hack-conducted-by-china-via-hosting-provider/ (from June 2025; shared hosting server compromised until 2 September, stolen internal credentials usable until 2 December 2025; selected users redirected; other experts put the end of the attack at 10 November)
  https://about.codecov.io/apr-2021-post-mortem/ and https://www.cisa.gov/news-events/alerts/2021/04/30/codecov-releases-new-detections-supply-chain-compromise (Bash Uploader altered from 31 January 2021, found on 1 April by a customer who compared the hash with the one on GitHub)
  https://unit42.paloaltonetworks.com/codecov-bash-uploader (the altered script sent out CI environment variables)
  https://cert.pl/en/posts/2026/04/CVE-2026-42248 and https://nvd.nist.gov/vuln/detail/CVE-2026-42248 (Ollama for Windows: the verification routine always reports success; 0.12.10 to 0.17.5 confirmed vulnerable, other versions not tested)
  Ollama source, app/updater/updater_windows.go, from proxy.golang.org/github.com/ollama/ollama: verifyDownload() is only `return nil` in 0.12.10, 0.17.5, 0.22.0 and 0.23.2; from 0.23.3 (May 2026) it calls WinVerifyTrustEx and checks the signer's name
  https://us-cert.cisa.gov/ncas/alerts/aa20-352a (SolarWinds: malicious DLL signed with the company's genuine certificate) and https://krebsonsecurity.com/?p=54011 (source file swapped during the build)
  Techniques:
  https://theupdateframework.io/specification (TUF: rollback and freeze attacks, separate keys for separate roles, limiting the damage of a stolen key)
  https://pip.pypa.io/en/stable/topics/secure-installs/ (--require-hashes: every requirement needs a pinned version and a local hash)
  https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity (hash compared before the script runs; cross-origin files need CORS)
  https://docs.openssl.org/3.0/man3/EVP_DigestVerifyInit/ (return values of EVP_DigestVerify)
  https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust (WinVerifyTrust)
  https://jarlob.github.io/en/blog/Authenticode-verification-vulnerability-pattern-CreateFromSignedFile and https://github.com/dotnet/runtime/issues/109941 (CreateFromSignedFile doesn't validate the signature); obsolete in .NET 9 (SYSLIB0057) according to the attribute in the NuGet package Microsoft.NETCore.App.Ref 9.0.0
  Checked by running (Jan 2027), with good, replaced, and where it applies old or wrongly signed files: Python (cryptography, stubbed HTTP), PHP 8.3 (local files), Java, Go and C++ (OpenSSL 3, stubbed flash). The secure JavaScript was run in Chromium; the vulnerable JavaScript and Go were not run. Both C# versions compile on .NET 8; the secure one was run with a good, a changed and a DER-encoded signature (the last is refused).
-->
# CWE-494
order: 56
name: Download of Code Without Integrity Check
short: Unverified Updates and Downloads
category: Cryptography

## Summary
A courier in the right uniform brings your new medicine. The box has an unbroken seal and a note: "The seal number should be 4711." You look at the seal, and it says 4711. Are you safe? Not really. Whoever packed the box also wrote the note. If the box was swapped on the way, so was the note. You'd be safer if your doctor had told you the number last week.

Programs receive such boxes all the time: an app that updates itself, a build that downloads a tool, a website that loads a script from somebody else's server, a CMS that installs a plugin. What arrives is **code**, and it will run with all the rights of the program that fetched it. So one question has to be answered before it runs: is this really what the publisher made?

Walk-through: a popular editor asks `updates.example.com` for the newest version, downloads the installer and starts it. The connection uses HTTPS. Mallory doesn't attack the connection. She breaks into the web server and replaces `setup.exe` with her own. The next morning thousands of editors ask for updates, receive her file over a perfectly encrypted connection, and run it. HTTPS proved that the file came from the right *server*. It can't know that the server has a new boss.

The team publishes a SHA-256 **hash** (a fingerprint of the file) next to the installer, and the editor compares the two. Mallory changes both. The hash is the note in the box: it helps only if it reached you some other way than the file did.

Two things do work. If you know in advance exactly which file you want, **pin its hash** in your own code or repository. If you don't, because updates are by nature files that don't exist yet, use a **digital signature**: the publisher signs each release with a private key that is kept away from the download server, and your program checks it with a public key that it already contains. Mallory can replace every file on the server, but she can't sign hers.

## Impact
The attacker runs code on every machine that updates or builds, often without a single click, because updates are supposed to be automatic. One break-in at the publisher becomes thousands of break-ins at the users, through a channel they were told to trust.

A real case: in 2025, attackers got into the shared hosting server behind the website of **Notepad++**, a text editor used by millions. They didn't touch the editor's source code. They redirected the update requests of *selected* users to their own server, which answered with a malicious installer. It began in June 2025. According to the hosting provider, the intruders lost access to the server itself on 2 September, but the credentials they had stolen could still be used to redirect traffic until 2 December. The updater in older versions didn't properly check what it had downloaded (CVE-2025-15556). Since version 8.8.9 it checks the installer's signature and certificate and stops if they are wrong. Since 8.9.2 the server's answer, which says where to download the installer, must be signed too.

Build servers are a target as well. In January 2021 somebody changed the upload script of **Codecov**, a tool that many companies downloaded and ran in every build. The new version also sent the build's environment variables, often full of passwords and keys, to the attacker. This went on for two months, until one customer compared the script's hash with the one published on GitHub and saw that they differed. The hash was public, so every build could have made the same comparison before running the script.

A check must also really check. In 2026, CERT Polska reported that the update routine of **Ollama** for Windows had a verification step that always answered "OK", whatever had been downloaded (CVE-2026-42248). The whole function was one line, `return nil`, which in Go means "no error". Version 0.23.3 replaced it with a real check.

## Prevention
- Never run downloaded code before you have verified it. That includes installers, plugins, scripts, container images, firmware and `curl | bash`.
- For a file you can name in advance, pin the exact version and its SHA-256 hash in your own repository. Package managers do this for you: commit the lock file, and install with `npm ci`, or with `pip install --require-hashes -r requirements.txt` and a hash for every package in that file.
- For updates, verify a digital signature (Ed25519 or ECDSA, for example) with a public key that is built into the program. Never download the key from the same place as the update.
- Keep the private key away from the web server, ideally in a hardware module or a signing service that needs a second person's approval. If it lies next to the files, a break-in takes both. Plan how you would replace it.
- Protect the build server as well. A signature proves who released a file, not that the file is harmless. In the SolarWinds attack, discovered in 2020, malicious code was slipped in during the build, and the company then signed it with its own genuine certificate.
- Don't accept a hash from the same server as proof. A CRC or an unsigned hash finds transmission errors, not attackers.
- Check *who* signed, not only that there is a valid signature. Anybody can obtain a certificate for their own name.
- Sign the product name and version together with the file, and refuse versions older than the installed one. Otherwise an attacker can serve an old, genuinely signed release with a known hole (a **rollback attack**).
- Verify the same bytes that you run. Don't download twice, and don't keep the file in a folder where other users can swap it between the check and the start.
- If the check fails or can't be done, stop and keep the old version. No "install anyway" button.
- On web pages, add `integrity` and `crossorigin` to scripts from other sites, or serve the files yourself.
- Use something that exists rather than inventing a format: the operating system's package manager or app store, Sigstore, or a framework such as The Update Framework (TUF), which also deals with rollback, with a server that hides new releases, and with limiting the damage of a stolen key.
- Test it: change one byte of an update, sign one with the wrong key, and offer an old version. All three must be refused.

## Quiz
Q: An app downloads `setup.exe` and `setup.exe.sha256` from the same server over HTTPS and compares them. Which problem does this check solve?
- [ ] An attacker has taken over the download server
- [x] The file was damaged or cut off on the way
- [ ] Somebody added malware on the machine where the publisher builds the program
- [ ] An attacker offers an old version with a known hole
> A damaged file no longer matches its hash, so that is found. But whoever controls the server can write a new hash for a new file, an old file matches its own old hash perfectly well, and a file that was infected before it was published gets a hash that fits the infected file. Against somebody on the server, you need a signature, or a hash that you got some other way.

Q: "Our updater uses HTTPS and checks the certificate properly, so nobody can give our users a fake update." What is wrong with this?
- [ ] Nothing, as long as the certificate hasn't expired
- [ ] HTTPS encrypts only the address, not the file
- [ ] HTTPS is only meant for web pages, not for programs
- [x] HTTPS protects the trip from the server to the user, but not against a server that was broken into
> HTTPS is necessary and does its job: nobody on the way can read or change the file. But it delivers a malicious file just as safely as a good one. In the Notepad++ case the trouble was on the hosting side, before any file started its journey.

Q: Where should the private key that signs your releases be kept?
- [x] On a separate system or hardware module that the download server can't reach
- [ ] On the download server, in a folder that isn't public
- [ ] In the app itself, so that it can check signatures
- [ ] In the source code repository, so that every developer can make a release
> The signature helps because a break-in at the download server isn't enough to make one. Put the key on that server and the advantage is gone. The app needs only the *public* key. A key in the repository is available to everybody who can read a copy of it.

Q: An updater checks the signature correctly with a built-in public key. An attacker who controls the server sends version 2.1, genuinely signed two years ago, to users who have 3.0. What happens if nothing else is checked?
- [ ] The signature has expired, so it is refused
- [ ] The signature fails, because it was made for other users
- [x] Version 2.1 is installed, and its old security holes are back
- [ ] Nothing bad, because signed software is safe
> A plain signature says "the publisher made this", not "this is the newest" or "this has no holes", and it doesn't expire by itself. The updater must compare the version with the installed one, and the version number must be covered by the signature, so that it can't be edited.

Q: A build downloads a tool, and its expected SHA-256 hash is written in the build file in your own repository. One morning the build stops with "unexpected checksum". What should you do first?
- [ ] Copy the new hash into the build file so that the build works again
- [ ] Switch off the check until the publisher has fixed it
- [ ] Run the download again until the hash matches
- [x] Find out why a file with a fixed version has changed, before running it
> There may be a harmless explanation, such as a release that was published twice, but this is exactly what an attack looks like too. Copying the new hash without looking turns the check into decoration. Trying once more rules out a broken download, but if the new hash stays, ask the publisher through another channel.
