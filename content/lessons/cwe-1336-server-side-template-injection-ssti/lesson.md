<!--
  Sources:
  https://cwe.mitre.org/data/definitions/1336.html (Improper Neutralization of Special Elements Used in a Template Engine)
  https://portswigger.net/research/server-side-template-injection (James Kettle, Black Hat USA 2015: detect, identify, exploit; the {{7*7}} / ${7*7} probes)
  https://portswigger.net/web-security/server-side-template-injection
  https://blog.orange.tw/posts/2016-04-uber-remote-code-execution-via-flask-jinja2-template-injection/ (Orange Tsai, 2016: Uber profile name rendered by Flask/Jinja2 in an e-mail)
  https://nvd.nist.gov/vuln/detail/CVE-2022-22954 (VMware Workspace ONE Access / Identity Manager, FreeMarker SSTI, CVSS 9.8, exploited in the wild; CISA AA22-138B)
  https://nvd.nist.gov/vuln/detail/CVE-2023-22527 (Atlassian Confluence Data Center/Server template injection, CVSS 10, exploited in the wild)
  https://nvd.nist.gov/vuln/detail/CVE-2025-23211 (Tandoor Recipes < 1.5.24: Jinja2 SSTI reachable by any user, CVSS 3.1 9.9; OffSec write-up https://www.offsec.com/blog/cve-2025-23211/)
  https://nvd.nist.gov/vuln/detail/CVE-2025-27516 and GHSA-cpwx-vrp4-4pq7 (Jinja < 3.1.6: |attr filter reaches str.format and escapes the SandboxedEnvironment)
  https://nvd.nist.gov/vuln/detail/CVE-2025-25362 (spacy-llm 0.7.2: LLM prompt template field rendered by Jinja2, arbitrary code execution)
  https://jinja.palletsprojects.com/en/stable/sandbox/
  https://github.com/Shopify/liquid (README: "non evaling and secure", made so that users can edit templates; it has for and if tags, so it isn't logic-less)
  https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection and the OWASP WSTG page "Testing for Client-Side Template Injection" ({{7*7}} can also be evaluated in the browser; confirmed through search results)
  https://freemarker.apache.org/docs/app_faq.html#faq_template_uploading_security (TemplateClassResolver, ?new and ?api; also says to restrict
  the object wrapper with a WhitelistMemberAccessPolicy, that SAFER_RESOLVER is not enough, and that DoS can't be prevented at the FreeMarker level)
  https://pkg.go.dev/text/template (range accepts an integer, so a template can loop without any data)
  https://pkg.go.dev/text/template (templates can read fields and call exported methods of the data passed to Execute)
  https://github.com/pantor/inja (README: includes are resolved from the file system unless set_search_included_templates_in_files(false))
  https://github.com/toddams/RazorLight (CompileRenderStringAsync compiles the template string to C#)
  Search inspiration (Dec 2026): a run of 2025-2026 advisories for Jinja2 template injection in self-hosted apps and LLM tooling
  (Tandoor, spacy-llm, PySpur, Skyvern), plus the Jinja sandbox escape CVE-2025-27516.
  The published site and some advisory hosts could not be fetched from the authoring sandbox; details come from NVD, GitHub advisories
  and vendor pages as summarized in search results, and from the project READMEs.
  https://blog.orange.tw/2016/04/bug-bounty-uber-ubercom-remote-code_7.html (original address of the Uber write-up, 7 April 2016: the name was stored, then used to build the e-mail template; a loop expression ran too; a sandbox limited some dangerous functions)
  https://unit42.paloaltonetworks.com/cve-2022-22954-vmware-vulnerabilities/ (VMware: advisory 6 April 2022, exploitation confirmed 13 April, Mirai variants dropped)
  Checked by running (Dec 2026, Flask with Jinja2 3.1.6): every Jinja2 payload and quiz option in this file, including what escape() does to them.
-->
# CWE-1336
order: 37
name: Improper Neutralization of Special Elements Used in a Template Engine
short: Server-Side Template Injection (SSTI)
category: Injection

## Summary
Every "Hi Alice, your order has shipped" message starts as a form letter with blanks in it: "Hi ____, your order has shipped". Software that fills in such letters is called a *template engine* (Jinja2, FreeMarker, EJS, Razor, Go's `text/template`). You give it a **template**, the letter with its blanks, and **data**, the words that go in them.

The catch is that the template is really a small program. In Jinja2, `{{ user.name }}` looks up a value, `{% for %}` loops, and most engines can also call methods. Server-side template injection (SSTI) happens when user input ends up in the **template** instead of the **data**. You wanted the customer to fill in the blank. You handed them the pen and the letterhead.

In code, the difference is tiny. This is safe: `render_template_string("<p>Hi {{ name }}</p>", name=name)`. This is not: `render_template_string("<p>Hi " + name + "</p>")`. Both greet Alice perfectly, so tests pass and reviewers nod. Now a customer signs up with the name `{{7*7}}`. The safe version prints `Hi {{7*7}}`, which is odd but harmless. The unsafe one prints `Hi 49`. Your greeting just did arithmetic for a stranger.

Walk-through: the attacker first types a sum into every field that might come back in a page, an e-mail or a PDF. Engines use different syntax (`{{7*7}}` for Jinja2, `${7*7}` for FreeMarker, `<%= 7*7 %>` for EJS), so whichever one comes back as `49` also hints at which engine is running. Next they swap the sum for something useful. In Jinja2, `{{ config.SECRET_KEY }}` prints the key that signs a Flask app's sessions. Then they climb: `{{ cycler.__init__.__globals__.os.popen('id').read() }}` starts at `cycler`, a harmless helper that Jinja2 offers to every template, steps from there to Python's `os` module, and runs a shell command. A sign-up form has become a terminal.

SSTI is easily mistaken for cross-site scripting, because both start with odd text in a form. But XSS runs in the victim's *browser*, and SSTI runs on your *server*. Escaping the output doesn't help either: by the time there is any output to escape, the attacker's code has already run. And look beyond web pages. The same bug lives in e-mail and PDF generators, chatbot and LLM prompt templates, and anywhere someone built a "customizable message" with a `+`.

## Impact
In engines that can reach the host language (Jinja2, Mako, FreeMarker, Velocity, Thymeleaf expressions, EJS, Pug, Razor), SSTI usually means **remote code execution** with your application's privileges. From there it is a short walk to the database and the cloud credentials.

Weaker engines still leak. Go templates and C++ Inja can print any field of the data they were given, such as API keys or other users' records, and can loop until the CPU gives up. Go templates can also call the data's exported methods, and Inja can include files from disk unless that is switched off.

A real incident: in 2016 the researcher Orange Tsai changed his **Uber** profile name to `{{ '7'*7 }}`. Then an e-mail from Uber arrived, and where his name should have been it said `7777777`. That answer gives away more than the bug. Multiply the *text* "7" by seven and Python repeats it, where many other languages would say 49, so it points to Python, and to Jinja2 in particular. A name with a loop in it ran too, and he reported the bug to Uber as remote code execution. The name had been saved in one place and pasted into a template in another, which is why testing only the form you typed it into isn't enough.

Criminals like this bug as well. VMware Workspace ONE Access (CVE-2022-22954, CVSS 9.8) could be made to run commands with one request and no login. VMware published the fix on 6 April 2022, and a week later confirmed that attackers were already using the hole; some installed Mirai botnet malware. Atlassian Confluence (CVE-2023-22527, CVSS 10) followed a similar script. And in 2025, Tandoor Recipes (CVE-2025-23211, CVSS 9.9) let any logged-in user run commands on the server by hiding template code in a recipe. Season to taste.

## Prevention
- Treat template source as code: load templates only from files or constants you ship. Pass user input as a variable in the data (`{{ name }}`), never by concatenating, formatting or interpolating it into the template string.
- Look for the functions that compile a string as a template, such as `render_template_string`, `Environment.from_string`, `ejs.render`, `pug.compile`, `new Template(..., new StringReader(...))`, `template.New(...).Parse(...)` and `CompileRenderStringAsync`, and check that their first argument is never built from input.
- If users really must write templates (e-mail designers, notification texts, LLM prompt configs), use a logic-less engine (Mustache), an engine designed for templates written by users (Liquid; it has loops and conditions but doesn't run host-language code, so review any custom tags and filters you add), or a sandbox (`jinja2.sandbox.ImmutableSandboxedEnvironment`; FreeMarker with `TemplateClassResolver.ALLOWS_NOTHING_RESOLVER`, `?api` left disabled, and an object wrapper with a `WhitelistMemberAccessPolicy` so templates can call only the Java methods you allow). Keep the engine patched, since sandboxes are bypassed from time to time.
- Pass the template a small view object with only the values it needs, not your whole user, request, config or service objects. Whatever the template can reach, an injected template can reach too.
- Render user-authored templates in a low-privilege process or container with no secrets in its environment and no outbound network, and with time and output-size limits.
- Don't hand the request body or query to a renderer as its whole options/data object: several engines read settings from it (EJS CVE-2022-29078 let `?settings[view options][outputFunctionName]=...` inject code).
- Test with polyglot probes such as `${{<%[%'"}}%\` and `{{7*7}}`/`${7*7}`/`<%= 7*7 %>` in every field that ends up in rendered text, including e-mails and PDFs. A `49` means that some template engine evaluated the input, and an error is a strong hint. Look at the raw response, not the page in your browser: if the server sent `{{7*7}}` and the browser turned it into `49`, a front-end framework such as AngularJS did the sum. That is client-side template injection, which leads to XSS rather than code on your server.

## Quiz
Q: A Flask view returns `render_template_string("<h1>Hi " + name + "</h1>")`. A user sets their name to `{{7*7}}` and the page shows `Hi 49`. What does that prove?
- [ ] The page has a cross-site scripting bug, so other visitors' browsers are at risk
- [ ] Not much: the engine can do sums, but a sum can't hurt anyone
- [x] The name is compiled as part of the template, so the attacker can run template code on the server
- [ ] The view forgot to check that names contain only letters
> The sum is harmless, but it proves that the *server* evaluates whatever is typed. The next name won't be a sum: it will walk from a template object to Python's `os` module and run a command. XSS would run in a browser, and this 49 was calculated before the page was sent. Letters-only names would block this payload (and annoy everyone called O'Brien), but the bug is that the name is in the template at all.

Q: Which change properly fixes the Flask view above?
- [x] `render_template_string("<h1>Hi {{ name }}</h1>", name=name)`
- [ ] `render_template_string("<h1>Hi %s</h1>" % name)`
- [ ] `render_template_string("<h1>Hi " + escape(name) + "</h1>")`
- [ ] `render_template_string("<h1>Hi " + name.replace("{{", "") + "</h1>")`
> The template is now a constant and the name is data, so Jinja2 never parses it, and Flask HTML-escapes it as a bonus. `%s` looks like a placeholder, but Python fills it in *before* Jinja2 sees the string, so it is the same bug as `+`. `escape()` changes `<`, `>`, `&` and quotes but leaves braces alone, so `{{7*7}}` and `{{ config }}` still work. Removing `{{` misses `{% %}`, which can run code too.

Q: A Go service runs `template.New("p").Parse("Hello " + name)` with `html/template`, and executes it with a struct holding the current user and the app config. Go templates can't import packages. What can an attacker still do?
- [ ] Nothing, because `html/template` escapes the output
- [ ] Nothing, because Go is compiled, so there is no code to inject at runtime
- [ ] Run shell commands with `{{ os.popen "id" }}`
- [x] Print any exported field the data can reach, such as `{{.Config.StripeKey}}`, and call its exported methods
> Go templates are deliberately limited, so there is no route to a shell unless your own data offers one. But they can read every exported field of what you pass to `Execute`, and this app passed its config. Escaping makes a leaked key *display* safely, which is not much comfort. And although Go is compiled, the template is parsed while the program runs.

Q: Your product lets customers design their own notification e-mails using template syntax. What is the safest design?
- [ ] Use the app's normal Jinja2 environment, and turn on autoescaping
- [x] Use a logic-less or sandboxed engine, pass in a few plain values, and render in an isolated worker with time limits
- [ ] Reject templates that contain `os`, `import` or `__class__`
- [ ] Use the app's normal Jinja2 environment, but only for paying customers
> Here customers write templates on purpose, so treat each one as a program from a stranger: limit what it can do, what it can see, and what breaks if it escapes (sandboxes do get bypassed, for example CVE-2025-27516 in Jinja2). Autoescaping only affects printed values, not what the template runs. Word lists fail to tricks like `'__cla' ~ 'ss__'`, where the template glues the banned word together itself. And attackers own credit cards, not always their own.

Q: You are reviewing four snippets. `GREETING` is the constant `"Hi {{ name }}"`, and `name` comes from the user. Which one is vulnerable?
- [ ] `render_template("hi.html", name=name)`
- [ ] `env.from_string(GREETING).render(name=name)`
- [x] `env.from_string(GREETING.replace("{{ name }}", name)).render()`
- [ ] `render_template_string(GREETING, name="{{7*7}}")`
> Ask one question of each line: does user input reach the *template*, or only the *data*? The `replace` puts the name into the source before the engine reads it, so the attacker writes part of the program. Functions like `from_string` and `render_template_string` deserve a second look, but they are safe with a constant template. The last snippet even passes an attack string as data, and simply prints `Hi {{7*7}}`: engines don't evaluate the values they fill in.
