<!--
  Sources:
  https://cwe.mitre.org/data/definitions/943.html (Improper Neutralization of Special Elements in Data Query Logic)
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection (operator injection with $ne/$gt/$regex, $where JavaScript injection)
  https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html (validate type and format, use safe APIs)
  https://www.mongodb.com/docs/manual/reference/operator/query/where/ ($where runs JavaScript on the server and cannot reach globals such as db; $accumulator, $function and $where deprecated starting in MongoDB 8.0)
  https://www.mongodb.com/docs/manual/core/map-reduce/ (map-reduce deprecated starting in MongoDB 5.0)
  https://www.mongodb.com/docs/manual/core/server-side-javascript/ (security.javascriptEnabled / --noscripting turns server-side JavaScript off)
  https://thecodebarbarian.com/whats-new-in-mongoose-6-sanitizefilter.html and https://mongoosejs.com/docs/tutorials/query_casting.html (Mongoose sanitizeFilter wraps objects in the filter in $eq)
  https://nvd.nist.gov/vuln/detail/CVE-2024-53900 and https://nvd.nist.gov/vuln/detail/CVE-2025-23061 (Mongoose: $where in populate() match, fixed in 8.8.3; nested $where bypass fixed in 8.9.5)
  https://www.theregister.com/2025/02/20/mongoose_flaws_mongodb/ (the two Mongoose flaws, February 2025; the bypass nested $where inside $or)
  https://osv.dev/vulnerability/GHSA-wpg9-53fq-2r8h and https://advisories.gitlab.com/npm/mongoose/CVE-2026-42334/ (sanitizeFilter did not recurse into $nor; fixed in 6.13.9, 7.8.9, 8.22.1 and 9.1.6)
  https://nvd.nist.gov/vuln/detail/CVE-2026-40351 (FastGPT before 4.14.9.5: login endpoint used a TypeScript type assertion with no runtime check, {"$ne": ""} as the password logged in as any user including root; CVSS 9.8; mapped to CWE-943)
  https://expressjs.com/en/api.html#app.settings.table (Express 4 "query parser" defaults to "extended", the qs library, which turns token[$ne]=x into an object)
  https://www.mongodb.com/docs/drivers/java/sync/current/ (Java driver encodes java.util.Map values as embedded documents); Jackson rejects a JSON object for a String property (MismatchedInputException); Go encoding/json returns UnmarshalTypeError for an object into a string field; nlohmann::json get<std::string>() throws type_error 302 on a non-string
  Sources for the incident in Impact (Rocket.Chat, CVE-2021-22911):
  https://www.sonarsource.com/blog/nosql-injections-in-rocket-chat/ (SonarSource, 2021: two NoSQL injections in 3.12.1; unauthenticated blind injection in getPasswordPolicy, $regex leaks a user's password reset token character by character; a second, authenticated injection escalates to admin; admin leads to code execution; fixed with type checks)
  https://hacktricks.wiki/en/network-services-pentesting/pentesting-web/rocket-chat.html and https://github.com/CsEnox/CVE-2021-22911 (the second step: a top-level $where in the users.list query parameter, used by a low-privileged user to leak an admin's reset token and 2FA secret)
  https://nvd.nist.gov/vuln/detail/cve-2021-22911 (Rocket.Chat server 3.11, 3.12 and 3.13; fixed in 3.11.4, 3.12.4 and 3.13.2)
  https://portswigger.net/daily-swig/nosql-injection-bugs-in-rocket-chat-left-servers-open-to-rce-attacks (news coverage)
  https://www.exploit-db.com/exploits/50108 (public exploit, Rocket.Chat 3.12.1)
-->
# CWE-943
order: 49
name: Improper Neutralization of Special Elements in Data Query Logic
short: NoSQL Injection
category: Injection

## Summary
"We use MongoDB, so we can't have SQL injection" is true, and beside the point. Document databases have a query language too, and it isn't written as a string: it is written as **objects**. In `{ "resetToken": "9f2c…" }` the value is a plain string, so the query means "equals". In `{ "resetToken": { "$ne": null } }` the value is an object whose key starts with `$`, so the database reads it as an *operator*: "is not null". Same field, same code, completely different question.

A walk-through: the reset-password endpoint takes JSON and does `users.findOne({ resetToken: body.token })`. The developer imagined `body.token` is always a string, because the reset email always puts a string there. But JSON can carry objects, and so can form posts in frameworks that turn `token[$ne]=x` into `{ "$ne": "x" }`. Mallory clicks "forgot password" for `admin@shop.example`, so the admin now has a pending token she doesn't know. Then she sends:

`{ "token": { "$ne": null }, "newPassword": "hunter2" }`

The query now asks "find a user whose reset token is anything at all". On a quiet site that is the admin, and the code sets the admin's password to hers. She never saw the token. And where an endpoint only *checks* a token without using it up, `{ "$regex": "^a" }` lets her read the token one character at a time from whether the endpoint says "invalid token" or not.

Nothing was concatenated and no quote was escaped wrongly, which is why this slips through code review. The bug is a **type confusion**: a value that should be a string reached the query as an object. The older, string-shaped cousin still exists too: building a `$where` clause such as `"this.name == '" + name + "'"` runs as JavaScript on the database server, so a `'` breaks out exactly as in SQL injection.

## Impact
Operator injection usually lands on the most sensitive lookups: login (`{ "password": { "$ne": "" } }` matches any password), password reset and invitation tokens, API keys and "find my own records" filters. The results range from logging in as anyone, typically the first account in the collection, which is often the administrator, to reading secrets one character at a time with `$regex` and slowing the database down with expensive patterns. Where server-side JavaScript is enabled, `$where` injection runs the attacker's JavaScript on the database server: it can't reach the `db` object, but it can make every document match or keep the server busy in a loop.

It keeps turning up in current software. In 2026 FastGPT's login endpoint (CVE-2026-40351, CVSS 9.8) cast the password with a TypeScript type assertion, which disappears at run time, so `{ "$ne": "" }` logged the attacker in as any user, including root. Libraries that sanitize for you have gaps too: Mongoose let `$where` through in a `populate()` match (CVE-2024-53900, fixed in 8.8.3) and again when it was nested deeper, for example inside `$or` (CVE-2025-23061, fixed in 8.9.5).

A real incident: in 2021 SonarSource found that Rocket.Chat, a popular self-hosted team chat, passed a client-supplied token straight into a MongoDB query in an unauthenticated method (CVE-2021-22911). By sending `$regex` objects instead of a string, an attacker could request a password reset for a user, leak that reset token one character at a time and take over the account. A second NoSQL injection, reachable by any logged-in user, then let them escalate to an administrator, and with the admin's ability to add integration scripts, run code on the server. Rocket.Chat fixed it in 3.11.4, 3.12.4 and 3.13.2 with exactly the cure this lesson teaches: checking that each parameter has the type it should. Public exploit code followed.

## Prevention
- Check the **type** of every value from the request before it reaches a query: a token, email or password must be a string (and not empty), an ID a string of the expected format. Reject anything else with 400, don't convert it.
- Bind request bodies to typed models (a Java record, a C# record, a Go struct, a validated schema with zod, pydantic or similar) instead of generic maps and `any`. The JSON parser then refuses an object where a string belongs. A TypeScript `as string` is not a check: it vanishes at run time.
- Build filters with the driver's builders (`Filters.eq`, `Builders<T>.Filter`, `bson.D`, `make_document`) from those checked values. Never assemble a query by concatenating JSON text, and never pass a client-supplied object through as a filter.
- In Mongoose, turn on `sanitizeFilter` globally with `mongoose.set("sanitizeFilter", true)`, which wraps any nested object with a `$` key in `$eq`, and keep Mongoose up to date: the option has had bypasses of its own, such as not sanitizing inside `$nor` (CVE-2026-42334, fixed in 6.13.9, 7.8.9, 8.22.1 and 9.1.6). Treat it as a safety net, not a replacement for type checks.
- Don't use `$where`, `$function`, `$accumulator` or `mapReduce` with user input; they run JavaScript on the server (`$where`, `$function` and `$accumulator` are deprecated since MongoDB 8.0, map-reduce since 5.0). Turn server-side JavaScript off (`security.javascriptEnabled: false`) if you don't need it.
- Keep secrets out of equality lookups when you can: store reset tokens and API keys hashed, look them up by the hash of the submitted string, and compare password hashes in code after finding the user by username.
- Give the database user only the rights the app needs, and rate-limit token and login endpoints so a `$regex` guessing game takes forever.

## Quiz
Q: The code is `users.findOne({ email: req.body.email, password: req.body.password })` behind `express.json()`. What does the request body `{"email": "admin@shop.example", "password": {"$ne": ""}}` do?
- [ ] Nothing: no string concatenation means no injection
- [ ] The database throws a type error, so the login fails
- [x] It logs in as the admin, because `{"$ne": ""}` is read as the operator "not equal to the empty string", which matches any password
- [ ] It only works on SQL databases
> MongoDB queries are made of objects, and an object whose key starts with `$` is an operator. The parser hands the object over intact, so the condition becomes "password is anything but empty". (Storing plaintext passwords is a second bug here: find the user by email, then verify a password hash in code.)

Q: A TypeScript handler declares `const token = req.body.token as string;` before `findOne({ resetToken: token })`. Why doesn't that prevent operator injection?
- [ ] It does: TypeScript rejects objects where a string is declared
- [x] Type assertions are erased at compile time; nothing checks the value when the request arrives, so an object still reaches the query
- [ ] Because `as string` converts the object to the text `[object Object]`
- [ ] Because MongoDB ignores the TypeScript types of its arguments only in production builds
> TypeScript's types exist only at compile time. `as string` tells the compiler to trust you; at run time the value is whatever JSON the client sent. This is exactly what happened in FastGPT (CVE-2026-40351). Check `typeof token === "string"` or validate the body with a schema library.

Q: A Flask endpoint runs `users.find_one({"reset_token": data.get("token")})`. Besides `{"$ne": null}`, what does a body with no `token` field at all do?
- [ ] Nothing: `find_one` refuses a `None` value
- [ ] It raises `KeyError`, so the request fails safely
- [x] It looks for `reset_token: None`, which matches users with no reset token (and users whose field is null), so it can return an account that never asked for a reset
- [ ] It returns every user in the collection as a list
> `data.get("token")` returns `None` for a missing field, and in MongoDB `{field: null}` matches documents where the field is null *or missing*. Requiring a non-empty string closes this hole and the operator one at the same time.

Q: Which fix is the most robust for a token lookup?
- [ ] Stripping the characters `$` and `.` from the token string
- [ ] Wrapping the lookup in try/catch
- [x] Rejecting the request unless the token is a non-empty string, then building the filter with the driver's builder (and storing tokens hashed)
- [ ] Switching the endpoint from JSON to form posts
> Removing characters from a string does nothing when the attack is that the value is not a string at all. try/catch doesn't fire, because the malicious query is perfectly valid. Form posts don't help either: extended query parsers such as `qs` turn `token[$ne]=x` into an object. A type check stops the object at the door, and looking up a hash of the token means only strings can ever be compared.
