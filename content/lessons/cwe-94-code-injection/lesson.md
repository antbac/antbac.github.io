<!--
  Sources:
  https://cwe.mitre.org/data/definitions/94.html
  https://owasp.org/www-community/attacks/Code_Injection
  https://nodejs.org/api/vm.html ("The node:vm module is not a security mechanism. Do not use it to run untrusted code.")
  https://docs.python.org/3/library/ast.html#ast.literal_eval
  Incident in Impact (Equifax, Apache Struts CVE-2017-5638 / S2-045):
  https://nvd.nist.gov/vuln/detail/CVE-2017-5638 (Jakarta Multipart parser, Struts 2.3.x before 2.3.32 and 2.5.x before 2.5.10.1, exploited in the wild in March 2017 via a crafted Content-Type header)
  https://struts.apache.org/docs/s2-045.html (OGNL in Content-Type; fixed in 2.3.32 and 2.5.10.1)
  https://oversight.house.gov/wp-content/uploads/2018/12/Equifax-Report.pdf (disclosed March 7, 2017; DHS alerted Equifax March 8; ACIS left unpatched)
  https://www.darkreading.com/attacks-breaches/gao-says-equifax-missed-flaws-intrusion-in-massive-breach (GAO-18-559: out-of-date patch notice list, scanning began two days after disclosure, about 9,000 queries to 51 databases over 76 days, 145.5 million plus 2.4 million people)
-->
# CWE-94
order: 10
name: Improper Control of Generation of Code ('Code Injection')
short: Code Injection
category: Injection

## Summary
Code injection happens when the app takes text from a user and runs it as code in its own language: through `eval`, `exec`, `new Function`, a script engine, a runtime compiler, or an expression language such as SpEL or OGNL. SQL injection lets the attacker write a database query. Code injection lets them write a few lines of your application, and your server runs those lines with all its privileges.

Think of a restaurant where the waiter, to save time, lets customers write their order directly on the kitchen's instruction board. "One pizza, extra cheese" works great. "One pizza, then give the customer at table 4 the contents of the till" also gets carried out, because the kitchen follows the board and doesn't care who wrote on it.

A walk-through: a "calculator" API returns `eval(expression)`. A normal user sends `{"expression": "2 * (3 + 4)"}` and gets `14`. The attacker sends `{"expression": "__import__('os').popen('cat /etc/passwd').read()"}` and gets the server's user list back in the `result` field, neatly formatted as JSON. Swap `cat /etc/passwd` for `env` and out come the database password and API keys. In Node.js the same trick is `require('child_process').execSync('env').toString()`, and in Java's SpEL it's `T(java.lang.Runtime).getRuntime().exec(...)`.

Why does this keep happening? `eval` is the world's most tempting shortcut. It turns "I need a formula feature" or "I need to parse this config" into one line of code. Then people try to make it safe by removing dangerous words, and lose: a blocklist of `import` misses `'__imp' + 'ort__'`, and an "empty" sandbox still lets Python reach every loaded class through `().__class__.__base__.__subclasses__()`. Interpreters are generous by design; that's their job.

## Impact
The attacker runs code inside your application process, so they can do anything it can: read files and environment variables (database passwords, cloud keys), query every database it's connected to, install a backdoor, and move on to other internal systems. There's no "only a little" code injection: one working expression is usually a shell.

A real incident: on March 7, 2017, Apache disclosed **CVE-2017-5638** in Apache Struts 2, a popular Java web framework, together with a fix. When an upload request arrived with an invalid `Content-Type` header, Struts' Jakarta Multipart parser built its error message by evaluating the header as an *OGNL expression*. So an attacker could put an expression that calls Java methods, such as starting a shell command, in a header that nobody even thinks of as input, and attacks were seen in the wild within days. The US Department of Homeland Security warned Equifax the next day, but the patch notice went to an out-of-date email list, and the online dispute portal stayed unpatched. Attackers started probing it two days after the disclosure and later spent 76 days inside, running about 9,000 queries against 51 databases. The bill: personal data of about 147.9 million Americans. One evaluated header, one missed patch.

## Prevention
- Never pass user input to `eval`, `exec`, `Function`, script engines, expression evaluators (SpEL, OGNL, MVEL) or runtime compilers. This includes "trusted" places that attackers can still write to: headers, file names, config uploaded by customers, database rows.
- If you only need data, use a data parser: `JSON.parse`, `json.loads`, `ast.literal_eval`. They build values and can't call anything.
- If users need formulas, parse them with a tiny grammar (numbers, operators, parentheses, maybe a fixed list of functions) or a purpose-built expression library, and evaluate the parse tree yourself. A parser can only produce what its grammar allows.
- Don't try to make `eval` safe with blocklists or "empty" globals, and don't treat Node's `vm` module or a stripped-down interpreter as a sandbox: Node's own docs say `vm` is not a security mechanism. If you truly must run user code, run it in a separate, locked-down process or container with no secrets, no network and strict time and memory limits.
- Don't let users control template source code (that's server-side template injection, CWE-1336), and don't build expression strings by concatenating user input into them.
- Keep frameworks patched quickly. Many famous code injections lived in the framework, not in the app's own code.

## Quiz
Q: A calculator endpoint runs `eval(expression)`. What's the right fix?
- [ ] Reject any expression containing `import`, `os` or `__`
- [ ] Wrap the `eval` in `try`/`except` so malicious input just returns an error
- [x] Parse the expression with a restricted grammar that only allows numbers, operators and parentheses, and evaluate the parse tree yourself
- [ ] Run `eval` with `{"__builtins__": {}}` as its globals
> Blocklists lose: attackers rebuild forbidden words at runtime (`'__imp' + 'ort__'`, `chr(95)*2`) or use `getattr` with built strings. `try`/`except` only hides errors; a successful attack doesn't raise anything. Empty `__builtins__` is a famous "sandbox" with famous escapes: from `()` you can walk `__class__.__base__.__subclasses__()` to a class that imports `os`. A grammar that can only express arithmetic can only ever produce arithmetic.

Q: What's a safe way to turn the string `"[1, 2, 3]"` into a list in Python?
- [x] `json.loads()` or `ast.literal_eval()`
- [ ] `eval()`, because the string clearly only contains a list
- [ ] `eval()` after checking that the string starts with `[` and ends with `]`
> Both safe options only parse literals and can't call anything. "Clearly only a list" is true for this string, not for the next request. And `[__import__('os').system('id')]` starts with `[` and ends with `]`, so the shape check happily passes it on to `eval`.

Q: A Node.js team runs customer formulas with `vm.runInNewContext(formula, {})`, reasoning that the empty context means the code can't reach `require` or `process`. Is that safe?
- [ ] Yes: code in a new context has no access to anything outside it
- [ ] Yes, as long as they also pass a `timeout` option
- [ ] No, but switching to `new Function(formula)` would fix it
- [x] No: `vm` isn't a security boundary, and a formula like `this.constructor.constructor('return process')()` gets back to the host's `process`
> Node's documentation says plainly that `vm` is not a security mechanism. Objects inside the context are still linked to the host's `Function` constructor, which builds a function in the host realm and hands back `process`, and from there `child_process`. A `timeout` only limits how long the attack takes. `new Function` is just `eval` with extra steps and runs in the main context. Parse formulas with a grammar instead.

Q: In the 2017 Equifax breach, the attacker's code arrived in the `Content-Type` header of an HTTP request. What's the lesson for your own code?
- [ ] Headers are set by the browser, so attackers can't change them; this was a browser bug
- [x] Every part of a request is attacker input, and a framework that evaluates any of it as an expression is code injection waiting to happen
- [ ] Only file uploads are dangerous, so disabling uploads would have been enough
- [ ] A web application firewall would have blocked it, so patching was optional
> An attacker doesn't need a browser: `curl -H "Content-Type: ..."` sends any header they like. Struts evaluated the header while building an error message for a bad upload request, so the bug wasn't about uploads being dangerous; any request could carry it. Firewall rules help once a signature exists, but attackers vary payloads, and Equifax's real failure was leaving a patch that had been out for months uninstalled.
