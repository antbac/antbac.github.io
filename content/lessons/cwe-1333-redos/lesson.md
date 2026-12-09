<!--
  Sources:
  https://cwe.mitre.org/data/definitions/1333.html (CWE-1333 Inefficient Regular Expression Complexity)
  https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS (evil regex patterns: (a+)+, ([a-zA-Z]+)*, (a|aa)+, (.*a){x})
  https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/ (WAF rule containing .*(?:.*=.*), CPU exhausted worldwide, about 27 minutes of 502s)
  https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016 (Stack Overflow, 34 minutes: ^[\s\u200c]+|[\s\u200c]+$ on a post with ~20,000 whitespace characters; the home page was the load balancer's health check)
  https://github.com/advisories/GHSA-27v5-c462-wpq7 (CVE-2026-4923, path-to-regexp >= 8.0.0 < 8.4.0, multiple wildcards plus a parameter, e.g. /*foo-*bar-:baz; fixed in 8.4.0)
  https://github.com/advisories/GHSA-9wv6-86v2-598j (CVE-2024-45296, path-to-regexp backtracking in routes with two parameters in one segment, e.g. /:a-:b, used by Express)
  Other 2026 CWE-1333 advisories seen while researching: picomatch extglobs (CVE-2026-33671), @hapi/content header parsing (CVE-2026-35213), defnull/multipart (CVE-2026-28356), ua-parser-js (CVE-2026-48125)
  https://learn.microsoft.com/dotnet/standard/base-types/regular-expression-options#nonbacktracking-mode (.NET 7+ RegexOptions.NonBacktracking)
  https://learn.microsoft.com/dotnet/standard/base-types/best-practices-regex#use-time-out-values (match timeouts)
  https://github.com/google/re2/wiki/WhyRE2 (linear-time guarantee; no backreferences or lookaround)
  https://pkg.go.dev/regexp (Go's standard regexp is RE2 syntax and runs in time linear in the input)
  https://github.com/dlclark/regexp2 (backtracking .NET-compatible engine for Go; MatchTimeout)
  https://docs.python.org/3/library/re.html (atomic groups and possessive quantifiers since Python 3.11)
  https://v8.dev/blog/non-backtracking-regexp (V8's experimental linear-time engine, --enable-experimental-regexp-engine and the /l flag)
  J. Davis et al., "The impact of regular expression denial of service (ReDoS) in practice", ESEC/FSE 2018 (super-linear regexes in thousands of npm and PyPI modules)
  Timings in the examples were measured on CPython 3, Node 22, OpenJDK 21, Go 1.x + regexp2 1.12 and libstdc++ std::regex; Java 21 defuses the classic (a+)+ shape but not the quadratic trim.
-->
# CWE-1333
order: 33
name: Inefficient Regular Expression Complexity
short: ReDoS (Regex Denial of Service)
category: Info & Resources

## Summary
Most regex engines in everyday use (Python's `re`, JavaScript, Java, .NET, PCRE, C++ `std::regex`) are **backtracking** engines. They try one way of matching. When that fails, they back up and try the next way, and they keep going until one works or every way has been tried. For most patterns that is fast. For some patterns, the number of ways to split the input grows *exponentially* or *polynomially* with its length. On input that almost matches but fails at the very end, the engine tries every one of those ways. That is **ReDoS**: a short string that keeps one CPU core busy for seconds, minutes or years.

The classic shape is a **quantifier inside a quantifier where both can match the same characters**: `(a+)+`, `([a-zA-Z0-9]+\s?)*`, `(\w+[.-]?)+@`. Take `^([a-z0-9]+-?)*$` and the input `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!`. The 30 letters can be cut into groups in 2^29 ways (`aaa|a|aa…`, because the `-` is optional), the `!` makes every cut fail, and the engine tries them all. Each extra `a` roughly doubles the time: with Python's `re`, 20 letters took under a tenth of a second and 30 take about a minute. (Some engines special-case particular shapes; recent Java versions, for example, finish this one instantly. No backtracking engine defuses them all, so don't rely on it.) **Alternatives that overlap** inside a quantifier (`(a|a?)+`, `(\d|\d\d)+`) are exponential in the same way. **Several `.*` in a row** (`.*.*=.*`) are polynomial instead: not exponential, but quadratic or cubic, so a 50 KB input is plenty.

There are two ways in. Either the *developer* wrote a vulnerable pattern and the attacker only supplies the text, as in validators, parsers, routers and sanitizers. Or the attacker supplies the *pattern* itself: a search box passed to `new RegExp(q)`, or a MongoDB `$regex` filter built from a query parameter. Then they don't even need a clever input; they send something like `(.*.*)*!`.

Walk-through: a sign-up form checks display names with `^([a-zA-Z0-9]+\s?)*$`. An attacker submits 40 letters followed by `!`. The worker thread handling the request spins at 100% CPU for hours (with Python's `re`, each extra letter doubles the roughly one minute that 30 letters take). Ten such requests occupy ten workers, and the site stops answering everyone else. There is no exploit code and no special traffic volume: a few hundred bytes per minute are enough.

## Impact
Denial of service, usually from a single machine and very little traffic. Node.js is hit hardest, because its one event-loop thread stops serving *every* request while a regex runs. Thread-pool servers (Java, .NET, Python with workers) lose a thread or worker per request, and a handful of requests take the whole pool. Regexes run in places people don't think of as "input handling": web application firewalls, log processors, routers and header parsers. Those are exactly the places that see all traffic.

Two well-known outages came from regexes the companies wrote themselves. In July 2016 Stack Overflow was down for 34 minutes because a post contained about 20,000 consecutive whitespace characters, and the code trimming it used `^[\s\u200c]+|[\s\u200c]+$` (`\u200c` is the invisible zero-width non-joiner). That trim is quadratic: for each of the 20,000 starting positions, the second alternative scanned the whole run of spaces, then failed at the non-space character after it. The post was on the home page, which the load balancer used as a health check, so servers were taken out of rotation. In July 2019 a new Cloudflare WAF rule containing `.*(?:.*=.*)` exhausted CPU on servers worldwide and returned 502 errors for about 27 minutes. Libraries keep shipping them too: path-to-regexp, the route matcher behind Express, had ReDoS advisories in 2024 (CVE-2024-45296) and again in 2026 (CVE-2026-4923, routes with several wildcards such as `/*foo-*bar-:baz`, fixed in 8.4.0). In 2026 alone, CWE-1333 advisories were published for picomatch, @hapi/content, multipart and ua-parser-js.

## Prevention
- Never build a regex from user input. Do a plain substring search (`includes`, `contains`, `in`) instead. If you really need a pattern, escape the input first (`re.escape`, `Pattern.quote`, `Regex.Escape`, `RegExp.escape` in Node 24+ and current browsers).
- Write unambiguous patterns: each character should be matchable in only one way. Replace `(\w+\s?)*` with `\w+(?:\s\w+)*`, where every repetition has to start with a separator. Avoid nested quantifiers, overlapping alternatives and several `.*` next to each other. Prefer negated classes (`[^=]*=`) to `.*=`.
- Bound the input length *before* the regex runs. Against polynomial patterns this is an effective cap: a quadratic trim that stalls on 20,000 spaces is harmless on a 200-character field. It does **not** fix an exponential pattern, where 30 characters already take about a minute, so a limit only helps if it is very small. Fix the pattern too.
- Use a linear-time engine where you can: Go's standard `regexp`, RE2 (`google-re2` for Python, `re2` for Node, RE2/J for Java, RE2 for C++), Rust's `regex`, or .NET 7+'s `RegexOptions.NonBacktracking`. They give up backreferences and lookaround in exchange for a guaranteed running time.
- Where you must keep a backtracking engine, set a match timeout (.NET `matchTimeout`, Go `regexp2`'s `MatchTimeout`) and use atomic groups (`(?>…)`, in Java, .NET, PCRE and Python 3.11+) or possessive quantifiers (`*+`, `++`, in Java, PCRE and Python 3.11+, but not .NET) to stop the engine from backtracking into a group.
- Don't hand-write regexes for things that have parsers: use a URL parser, an email library or the framework's header parser. For trimming whitespace, use `strip()`/`trim()`.
- Test patterns with a ReDoS checker (for example the recheck tool or a linter rule such as `eslint-plugin-regexp`'s `no-super-linear-backtracking`) and keep regex-heavy dependencies (routers, user-agent parsers, sanitizers) up to date.

## Quiz
Q: Why does `^([a-z0-9]+-?)*$` become extremely slow on `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!` but stay fast on `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`?
- [ ] The `!` character is a special token that disables the regex optimizer
- [x] Without the `!` the first attempt matches and the engine stops. With it every attempt fails at the end, so the engine tries every way of splitting the letters between the inner `+` and the outer `*`, and there are about 2^29 of them
- [ ] Regex engines scan the input backwards when it ends in punctuation
> A backtracking engine stops at the first success. ReDoS needs input that *almost* matches: a long ambiguous run followed by something that makes the overall match fail, which forces it to explore every combination.

Q: Which rewrite of `^(\w+\s?)*$` (words separated by optional whitespace) removes the catastrophic backtracking?
- [ ] `^(\w+\s?)+$`
- [ ] `^(\w*\s?)*$`
- [x] `^\w+(?:\s\w+)*$`
- [ ] `^((\w+)\s?)*$`
> In the original, a run of letters can be split between repetitions in many ways because the `\s?` is optional. In `\w+(?:\s\w+)*` each repetition must begin with exactly one whitespace character, so there is only one way to match any given input. The other options keep the nested, overlapping quantifier.

Q: A Node.js API does `items.filter(i => new RegExp(req.query.q, "i").test(i.name))`. What is the best fix?
- [ ] Wrap the call in `try`/`catch` so invalid patterns don't crash the server
- [ ] Run it in a `setTimeout` so it doesn't block the request
- [x] Don't treat user input as a pattern: use `i.name.toLowerCase().includes(q.toLowerCase())`, or escape `q` first, and cap its length
> `try`/`catch` catches syntax errors, not slow patterns, and `setTimeout` only delays the work: the regex still runs on the single event-loop thread and blocks everything. An attacker who controls the pattern can send `(.*.*)*!` and freeze the process. A plain substring search has no backtracking at all.

Q: Stack Overflow's 2016 outage came from trimming with `^[\s\u200c]+|[\s\u200c]+$`. There is no nested quantifier. Why was it slow on a post with 20,000 spaces followed by a non-space character?
- [ ] `\u200c` makes the engine switch to a slow Unicode mode
- [x] It is quadratic: at each of the 20,000 start positions the `[\s\u200c]+$` alternative scans the rest of the run of spaces, then fails because it isn't at the end
- [ ] The `|` makes every regex exponential
> Not every ReDoS is exponential. About 20,000 × 20,000 / 2 = 200 million steps is enough to stall a page. A simple loop over the characters from each end (or the language's `trim`/`strip`) does the same job in linear time.

Q: Which of these is a *guaranteed* defence against catastrophic backtracking, whatever pattern a developer writes?
- [ ] Compiling the regex once and caching it
- [ ] Adding the `^` and `$` anchors
- [x] Running it on a linear-time engine such as RE2, Go's `regexp` or .NET's `RegexOptions.NonBacktracking`
- [ ] Using a lazy quantifier (`*?`) instead of a greedy one
> Caching saves compile time, not match time. Anchors and lazy quantifiers change the order in which the engine tries the options, not how many there are. Automaton-based engines never backtrack, so their running time grows linearly with the input. The price is no backreferences or lookaround.
