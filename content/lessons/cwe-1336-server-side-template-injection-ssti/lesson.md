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
-->
# CWE-1336
order: 37
name: Improper Neutralization of Special Elements Used in a Template Engine
short: Server-Side Template Injection (SSTI)
category: Injection

## Summary
Template engines such as Jinja2, FreeMarker, EJS, Razor and Go's `text/template` turn a *template* plus *data* into text. The template is code: `{{ user.name }}` looks up a value, `{% for %}` loops, and most engines can also call methods, read object attributes and import classes. Server-side template injection happens when user input becomes part of the **template** instead of being passed in as **data**. The usual cause is string building: `render_template_string("<p>Hello " + name + "</p>")` instead of `render_template_string("<p>Hello {{ name }}</p>", name=name)`. Both look the same with a normal name. With `{{7*7}}` as the name, the first prints `Hello 49`, because the engine evaluated it. Walk-through: an attacker types `{{7*7}}` into a profile, a support form or a custom e-mail subject, and the welcome e-mail says "Hi 49". Different engines answer differently (`${7*7}` for FreeMarker, `<%= 7*7 %>` for EJS), so a few probes tell the attacker which engine runs, a method James Kettle described in his 2015 Black Hat research. Then they climb from any object to the runtime: in Jinja2, `{{ cycler.__init__.__globals__.os.popen('id').read() }}` runs a shell command, and in FreeMarker `${"freemarker.template.utility.Execute"?new()("id")}` does the same. It is related to cross-site scripting, but XSS runs in the victim's browser, while SSTI runs on your server. Output escaping does not help, because the problem is not in the output: the engine has already executed the attacker's code while building it. The same mistake appears outside web pages: in e-mail and PDF generators, chat-bot and LLM prompt templates, and anywhere a "customizable message" is built by concatenation.

## Impact
In engines that expose the host language (Jinja2, Mako, FreeMarker, Velocity, Thymeleaf expressions, EJS, Pug, Razor), SSTI usually means remote code execution with the application's privileges, and from there the database, cloud credentials and the rest of the network. Engines with less power still leak: Go templates and C++ Inja can read the fields of the data passed to them (configuration, API keys, other users' records) and loop until the server runs out of CPU; Go templates can also call the data's exported methods, and Inja can include files from disk unless that is switched off. In 2016 Orange Tsai found that Uber rendered the profile name as a Jinja2 template in an e-mail, so `{{ '7'*7 }}` came back as `7777777` and could be escalated to code execution. VMware Workspace ONE Access (CVE-2022-22954, CVSS 9.8) evaluated a FreeMarker template built from request input. It took one unauthenticated request, it was mass-exploited within days to install Mirai bots and backdoors, and CISA ordered US agencies to patch. Atlassian Confluence (CVE-2023-22527, CVSS 10) had an unauthenticated template injection that attackers began exploiting at scale days after disclosure, for example to install crypto-miners. In 2025, Tandoor Recipes (CVE-2025-23211, CVSS 9.9, fixed in 1.5.24) let any logged-in user put Jinja2 syntax in a recipe and run commands, as root in the default Docker setup, and spacy-llm (CVE-2025-25362) rendered a user-supplied LLM prompt template with Jinja2 and allowed code execution. Even Jinja's sandbox has had escapes (for example CVE-2025-27516, fixed in 3.1.6).

## Prevention
- Treat template source as code: load templates only from files or constants you ship. Pass user input as a variable in the data (`{{ name }}`), never by concatenating, formatting or interpolating it into the template string.
- Look for the functions that compile a string as a template, such as `render_template_string`, `Environment.from_string`, `ejs.render`, `pug.compile`, `new Template(..., new StringReader(...))`, `template.New(...).Parse(...)` and `CompileRenderStringAsync`, and check that their first argument is never built from input.
- If users really must write templates (e-mail designers, notification texts, LLM prompt configs), use a logic-less engine (Mustache, Liquid with no custom filters) or a sandbox (`jinja2.sandbox.ImmutableSandboxedEnvironment`; FreeMarker with `TemplateClassResolver.ALLOWS_NOTHING_RESOLVER`, `?api` left disabled, and an object wrapper with a `WhitelistMemberAccessPolicy` so templates can call only the Java methods you allow). Keep the engine patched, since sandboxes are bypassed from time to time.
- Pass the template a small view object with only the values it needs, not your whole user, request, config or service objects. Whatever the template can reach, an injected template can reach too.
- Render user-authored templates in a low-privilege process or container with no secrets in its environment and no outbound network, and with time and output-size limits.
- Don't hand the request body or query to a renderer as its whole options/data object: several engines read settings from it (EJS CVE-2022-29078 let `?settings[view options][outputFunctionName]=...` inject code).
- Test with polyglot probes such as `${{<%[%'"}}%\` and `{{7*7}}`/`${7*7}`/`<%= 7*7 %>` in every field that ends up in rendered text, including e-mails and PDFs. An error or a `49` means the input reached the template.

## Quiz
Q: A Flask view returns `render_template_string("<h1>Hi " + name + "</h1>")`. A user sets their name to `{{7*7}}` and the page shows `Hi 49`. What does that prove?
- [ ] The page is vulnerable to reflected XSS
- [x] The name is being compiled as part of the Jinja2 template, so the attacker can write template code that runs on the server
- [ ] Jinja2 has a bug in its arithmetic handling
> The engine evaluated the expression, so the input is template source, not data. From there the attacker can walk from any object to Python's `os` module and run commands. XSS would only affect the browser; this runs on the server.

Q: Which change fixes the Flask view above?
- [ ] HTML-escape `name` with `markupsafe.escape` before concatenating it
- [ ] Remove `{` and `}` from the name
- [x] `render_template_string("<h1>Hi {{ name }}</h1>", name=name)`
> Passing the value as data means the engine never parses it, and Jinja2 autoescapes it for HTML. `escape()` doesn't touch `{{ }}`, so the injection still works. Stripping braces is a blocklist that breaks legitimate input and misses other syntax such as `{% %}`.

Q: A Go service builds `template.New("p").Parse("Hello " + name)` with `html/template` and executes it with a struct holding the current user and the app config. Go templates can't import packages or run shell commands. What can an attacker still do?
- [ ] Nothing, because `html/template` escapes the output
- [x] Print any exported field reachable from the data, such as `{{.Config.StripeKey}}`, and call its exported methods
- [ ] Only cause XSS in their own browser
> Go templates are deliberately limited, but they can read every exported field and call every exported method of the data passed to `Execute`. The escaping applies to the *values* printed, not to the attacker's choice of what to print.

Q: Your product lets customers design their own notification e-mails with template syntax. What is the safest design?
- [ ] Use the same full-featured Jinja2 environment as the rest of the app, but review templates once a month
- [x] Use a logic-less or sandboxed engine, pass only a small set of plain values, and render in an isolated low-privilege worker with time limits
- [ ] Block the words `os`, `import` and `__class__` in submitted templates
> Customer templates are untrusted code. Limit what the language can do (logic-less or sandboxed), limit what data it can see, and limit the damage if a sandbox escape like CVE-2025-27516 turns up. Keyword blocklists are bypassed with string tricks such as `'__cla'~'ss__'` or the `|attr` filter.

Q: Why did CVE-2022-22954 in VMware Workspace ONE Access spread so fast?
- [ ] It needed physical access to a device
- [ ] It required a logged-in administrator to click a link
- [x] One unauthenticated HTTP request reached a FreeMarker template built from request input, which gave command execution on internet-facing servers
> No login and one request made it easy to scan and exploit at scale; attackers installed Mirai bots and backdoors within days. Template injection in a pre-authentication page is about as bad as it gets.
