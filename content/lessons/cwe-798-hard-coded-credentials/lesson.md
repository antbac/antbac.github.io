<!--
  Sources:
  https://cwe.mitre.org/data/definitions/798.html
  Incident in Impact (Toyota T-Connect, disclosed October 2022):
  https://www.theregister.com/2022/10/11/toyota_source_code_email_leak/ (subcontractor, December 2017 upload, closed 15 September 2022, 296,019 email addresses and customer management numbers)
  https://www.computerweekly.com/news/252525929/Contractor-left-Toyota-source-code-exposed-for-five-years
  https://techcrunch.com/2022/10/12/toyota-customer-email-addresses-exposed/ (key changed 17 September; names, phone numbers and card data not exposed)
  Figures:
  https://blog.gitguardian.com/the-state-of-secrets-sprawl-2025/ (23.77 million new secrets on public GitHub in 2024; 70% of secrets detected in 2022 still active; 35% of scanned private repos vs 4.6% of public repos contain a plaintext secret)
  https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
-->
# CWE-798
order: 26
name: Use of Hard-coded Credentials
short: Hard-coded Credentials
category: Credentials & Secrets

## Summary
A hard-coded credential is a password, API key, private key or token typed straight into the source code, a config file that ships with it, or the compiled program. It's the digital version of taping the house key to the front door and hoping only family reads the note that says "key's on the door".

The problem is that code travels, and the key travels with it. A line like `DB_PASSWORD = "Sup3rS3cret!"` gets read by every developer and contractor, copied to every laptop and CI runner, baked into every Docker image layer, and kept in every backup. Compiling doesn't hide it either: string constants sit in the binary as-is, and `strings app.exe` prints them in a second.

A walk-through: a developer pastes a cloud access key into `deploy.py` to get a demo working on Friday. On Monday they notice, delete the line and commit again. Too late: Git keeps every old version, so `git log -p` still shows the key. Months later the repo is made public "just for a conference talk". Bots that watch every public push on GitHub spot the key within minutes and start launching servers on the company's account. Nobody broke in. They logged in with the key the company published itself.

There's a second flavour: the *built-in* account. A router or app ships with the same `support`/`Sv3nd0r!2018` login on every unit, and the owner can't change or remove it. Once one person pulls it out of the firmware and posts it online, every device in the world is open at the same moment.

## Impact
The attacker doesn't need an exploit. They log in as your application, with everything that credential can reach: the production database, the cloud account, the payment API. To your logs it looks like a normal day, because it *is* your app's key doing app things. Leaked keys also live a long time: GitGuardian found about 23.8 million new secrets pushed to public GitHub in 2024 alone, and 70% of the secrets it found in 2022 still worked two years later. Private repos are no hiding place either: in GitGuardian's scans, 35% of private repos held at least one plaintext secret, compared with 4.6% of public ones.

A real incident: in October 2022 **Toyota** disclosed that a subcontractor building the T-Connect website had uploaded part of its source code to a public GitHub repository in December 2017. The code contained an access key for a data server holding customer records. It sat there for almost five years, until access was closed on 15 September 2022 and the key was changed two days later. Anyone who found it could read 296,019 customer email addresses and customer management numbers. Toyota couldn't rule out that someone had, and warned customers to watch for phishing. One string in one file, open for five years.

## Prevention
- Keep secrets out of code: read them at runtime from environment variables or, better, a secrets manager (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, Google Secret Manager).
- Better still, have no long-lived secret at all. Cloud workload identity (IAM roles, managed identities, OIDC federation from CI) hands out short-lived tokens that expire before anyone can misuse them.
- Fail closed: if a secret isn't configured, refuse to start. A fallback like `"changeme"` or `"dev-secret"` is a hard-coded credential waiting for a bad deploy.
- Run a secret scanner (gitleaks, trufflehog, GitHub secret scanning with push protection) as a pre-commit hook and in CI, and put `.env` files in `.gitignore`.
- When a secret leaks, **revoke and replace it first**, then check its usage logs. Rewriting Git history is cleanup, not a fix: clones, forks and scanners already have a copy.
- Never ship a shared default or "support" login in a product. Give each unit a unique credential, or make the owner set one on first use.

## Quiz
Q: A developer notices an AWS key committed to a public repo an hour ago and deletes it in a new commit. Is the problem solved?
- [ ] Yes, because the key is no longer in the current code
- [ ] Yes, as long as they also force-push to rewrite the history
- [x] No: the key has to be revoked and replaced, because it's still in the history and has probably been copied already
- [ ] No, but making the repository private will fix it
> Bots scan public pushes in near real time, so an hour is plenty. Deleting the line only changes the latest version; `git log -p` still shows the key. Force-pushing hides it from future readers, but forks, clones and scanner databases already have it. Making the repo private now is shutting the barn door after the horse has been photographed. Treat the key as stolen: revoke it, issue a new one, and check the account's logs for use.

Q: Which is the best way to give a cloud service its database password?
- [ ] Put it in `config.yaml` in a private repository that only the team can read
- [x] Fetch it at runtime from the platform's secrets manager, using the service's own workload identity
- [ ] Base64-encode it in the source so it doesn't look like a password
- [ ] Encrypt it with AES and store the key right next to it in the source
> Private repos leak too (laptops get stolen, contractors come and go, repos get made public), and GitGuardian found plaintext secrets in over a third of the private repos it scanned. Base64 is an encoding, not encryption: anyone can reverse it with one command. Encrypting with a key stored next to it is a locked box with the key taped to the lid. A secrets manager keeps the value out of the code, logs who read it, and lets you rotate it without a redeploy.

Q: The app reads `JWT_SECRET` from the environment, with `"dev-secret"` as a fallback when it's unset. What's the risk?
- [ ] None: production always sets its environment variables
- [ ] Only that local development is slightly less secure
- [ ] The fallback is fine as long as the repo is private
- [x] If production ever misses the variable, every token is signed with a secret printed in the source code
> A default secret *is* a hard-coded secret, just one that hides until a deployment is misconfigured, and "production always sets it" holds right up until the day someone renames a variable. Then anyone who has read the code can sign a token with `"role": "admin"`. It isn't only a dev problem, and a private repo still has many readers. The safe pattern is to crash at startup when the secret is missing.

Q: A team compiles the admin password into their C firmware. Why doesn't that keep it secret?
- [x] String literals are stored as-is in the binary, so `strings firmware.bin` prints them
- [ ] It does; compiled machine code can't be read back
- [ ] Only debug builds keep strings; stripping the symbols removes them
- [ ] It's safe if the password is long and random enough
> Compilers keep string constants intact in the data section. Stripping removes symbol names (function and variable names), not the data your program needs at runtime. Length doesn't help: a 64-character password is just as readable as `admin`, and it's the same on every device. XOR "obfuscation" barely slows anyone down, because the code that decodes it ships in the same binary. Anything you give to users can be read by them.
