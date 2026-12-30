<!--
Sources for the incident in Impact (Patreon, 2015):
- https://siliconangle.com/blog/2015/10/01/patreon-hacked-user-names-email-and-mailing-addresses-compromised/ (debug server open to the public, held a copy of production data)
- https://techcrunch.com/2015/10/05/patreon-hacked-gigabytes-of-data-and-code-leaked (data and source code dumped online)
- https://www.scworld.com/news/patreons-hack-exposes-data-on-2-3-million-users (2.3 million users)
- https://labs.detectify.com/writeups/how-patreon-got-hacked-publicly-exposed-werkzeug-debugger/ (Werkzeug debugger reachable, visible on Shodan for weeks; Detectify's assessment of the attack path)
CWE entry:
- https://cwe.mitre.org/data/definitions/200.html
-->
# CWE-200
order: 20
name: Exposure of Sensitive Information to an Unauthorized Actor
short: Sensitive Information Exposure
category: Info & Resources

## Summary
Your application knows a lot of things it shouldn't say out loud: password hashes, API keys, other users' addresses, which library version it runs, where its source code lives on disk. This weakness is the app saying them anyway, usually not through a clever attack but through a helpful feature doing exactly what it was built to do. Think of a hotel receptionist who answers "Which room is Ms. Jones in?" with the room number, her spare key and her credit card, because nobody told them which parts to leave out.

The most common leak is the lazy serializer. The `/api/me` endpoint does `return user`, and the framework faithfully turns *every* field into JSON. The attacker doesn't need a payload: they open the browser's network tab and read `"passwordHash": "$2b$12$…"`, `"mfaSecret": "JBSW…"` and `"isAdmin": false` in the response. The page only displays the name, so nobody on the team noticed. Worse, when someone adds `resetToken` to the database model next year, it quietly joins the API too.

The second classic is the chatty error page. The attacker sends `GET /api/orders/abc` (a word where a number is expected) and gets back a stack trace: the framework and its exact version, file paths like `/srv/shop/app/models.py`, a snippet of the SQL query, sometimes environment variables. That's a free floor plan for the next attack. Other leaks follow the same pattern: secrets written to logs, `.git` or `.env` files left in the web root, login forms that say "no such user" instead of "wrong username or password", and in C, structs sent over the network with uninitialized bytes still holding old memory.

## Impact
Sometimes the leak *is* the breach: personal data, password hashes or tokens go straight to whoever asked. More often it's reconnaissance. Version numbers point to known CVEs, file paths and SQL fragments make injection easier, and a list of valid usernames is half of a password-guessing attack.

A real case: in late September 2015, a development copy of the crowdfunding site Patreon was reachable from the internet, with the Werkzeug debugger switched on and a copy of production data behind it. That debugger is meant for a developer's laptop: when the app crashes, it shows the stack trace *and* a Python console to poke around in. Security firm Detectify, which had found and reported the exposed debugger shortly before, believes that console was the way in, since it lets anyone who can trigger an error run code on the server. Within days, about 15 GB of data on some 2.3 million users, plus Patreon's source code, was dumped online. Debug mode is a feature; debug mode on the internet is a gift.

## Prevention
- Build every response from an explicit allow-list of fields: a DTO, record, serializer or schema. Never return an ORM entity or database document directly, so that new columns stay private until someone deliberately exposes them.
- Show clients a generic error with a reference ID ("Something went wrong, ref `a1b2c3`") and keep the stack trace in server logs. Turn off debug mode, debug toolbars and developer exception pages in production, and make that the default rather than a setting someone has to remember.
- Keep secrets out of logs, URLs and error messages: mask tokens, passwords and card numbers before logging, since logs are read by more people and tools than your database.
- Make failures look the same from outside: "wrong username or password" for both cases, and the same response for "email sent" whether or not the account exists.
- Don't deploy what you don't serve: keep `.git`, `.env`, backups and source maps out of the web root, and drop version banners such as `X-Powered-By`.
- In C and C++, zero structs with `memset` before filling them, or serialize field by field, so padding never carries stale memory onto the wire.

## Quiz
Q: The `/api/me` endpoint returns the full `User` object, including `passwordHash`. The frontend only displays the name and email. What's the right fix?
- [ ] Nothing, because the frontend never shows the hash
- [ ] Remove the field in the frontend JavaScript before rendering
- [x] Return a response DTO on the server with only the fields the client needs
- [ ] Encrypt the response with HTTPS so the hash can't be read
> Whatever is in the response belongs to whoever made the request: one look at the network tab or a `curl` shows the hash, so hiding it in the UI or deleting it in the browser does nothing. HTTPS protects the data in transit from *other* people, not from the logged-in user who receives it. Decide on the server which fields leave, with an explicit list.

Q: A 500 error shows the full stack trace in the browser. Why does it matter, if the trace contains no passwords?
- [x] It tells attackers the framework, versions, file paths and code structure, which helps them pick and aim the next attack
- [ ] It doesn't matter, since an attacker can't change anything with read-only information
- [ ] It only matters if the stack trace mentions the database
- [ ] It matters only because it looks unprofessional to users
> Information exposure is often step one of a bigger attack: a version number maps to known CVEs, a SQL fragment shows how to shape an injection, a path shows where files live. And some debug pages go further than reading, like the Werkzeug console behind the Patreon breach. Show a generic message with a reference ID and keep the details in logs.

Q: A login form says "No account with that email" for unknown addresses and "Wrong password" for known ones. What's the problem?
- [ ] None, clear error messages are good usability
- [ ] Only that the messages are not translated
- [ ] The password check should run before the email check
- [x] It lets anyone test which emails have accounts, giving them a list of targets for password guessing and phishing
> Two different answers turn the form into an account checker. Reordering the checks doesn't help as long as the messages (or the response times) still differ. Use one message for both, such as "Wrong email or password", and do the same for password reset and sign-up flows.

Q: A team masks passwords in logs but logs full request URLs, such as `/reset?token=8f3a…`. Is that fine?
- [ ] Yes, logs are internal so anything can go in them
- [x] No, the reset token in the URL is a secret too, and logs are copied to many tools and people
- [ ] Yes, as long as the logs are deleted after a year
> Tokens in URLs end up in access logs, proxy logs, browser history and analytics, and anyone who reads them can reset the password while the token is valid. Logs are usually far less protected than the database. Keep secrets out of URLs where you can, and mask them before logging.
