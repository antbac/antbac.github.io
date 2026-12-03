# CWE-94
order: 10
name: Improper Control of Generation of Code ('Code Injection')
short: Code Injection
category: Injection

## Summary
The app builds code from user input and runs it through `eval`, dynamic compilation, expression or template engines, or scripting hosts. SQL injection lets attackers write database queries. Code injection lets them write part of your application.

## Impact
The attacker can run any code inside the application process and reach everything it can. The 2017 Equifax breach (about 147 million people) started with an Apache Struts bug (CVE-2017-5638): Struts evaluated an OGNL expression that attackers hid in the HTTP `Content-Type` header.

## Prevention
- Never pass user input to `eval`, `exec`, `Function`, script engines or runtime compilers.
- Parse data with data parsers (`JSON.parse`, `ast.literal_eval`) or write a small domain-specific parser.
- If you need user formulas, use a sandboxed, purpose-built expression library with a restricted grammar.
- Don't let users control template source code (server-side template injection).

## Quiz
Q: A calculator endpoint runs `eval(expression)`. What's the right fix?
- [ ] Block the word "import"
- [x] Parse the expression with a restricted grammar that only allows numbers and operators
- [ ] Wrap eval in try/catch
> Blocklists lose: attackers rebuild forbidden words at runtime (`'__imp' + 'ort__'`) or reach dangerous classes through `().__class__`. A try/catch only hides the errors. A dedicated parser can only ever produce arithmetic.

Q: What's a safe way to turn the string `"[1, 2, 3]"` into a list in Python?
- [ ] eval()
- [ ] eval() with `__builtins__` set to an empty dict
- [x] json.loads() or ast.literal_eval()
> An empty `__builtins__` is a well-known "sandbox" that is just as well known to be bypassed. `json.loads` and `ast.literal_eval` only parse literals and can't call anything.
