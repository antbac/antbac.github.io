<!--
  Sources:
  https://cwe.mitre.org/data/definitions/1333.html (CWE-1333 Inefficient Regular Expression Complexity)
  https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS (evil regex patterns: (a+)+, ([a-zA-Z]+)*, (a|aa)+, (.*a){x})
  https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/ (WAF rule containing .*(?:.*=.*), CPU exhausted worldwide, about 27 minutes of 502s)
  https://stackstatus.tumblr.com/post/147710624694/outage-postmortem-july-20-2016 (Stack Overflow, 34 minutes: ^[\s\u200c]+|[\s\u200c]+$ on a post with ~20,000 whitespace characters; the home page was the load balancer's health check; 10 minutes to find the cause, 14 to write the fix, 10 to roll it out; the regex was replaced with a substring function)
  https://github.com/advisories/GHSA-27v5-c462-wpq7 (CVE-2026-4923, path-to-regexp >= 8.0.0 < 8.4.0, multiple wildcards plus a parameter, e.g. /*foo-*bar-:baz; fixed in 8.4.0)
  https://github.com/advisories/GHSA-9wv6-86v2-598j (CVE-2024-45296, path-to-regexp backtracking in routes with two parameters in one segment, e.g. /:a-:b, used by Express)
  Other 2026 CWE-1333 advisories seen while researching (not mentioned in the text): picomatch extglobs (CVE-2026-33671), @hapi/content header parsing (CVE-2026-35213), defnull/multipart (CVE-2026-28356), ua-parser-js (CVE-2026-48125)
  https://learn.microsoft.com/dotnet/standard/base-types/regular-expression-options#nonbacktracking-mode (.NET 7+ RegexOptions.NonBacktracking)
  https://learn.microsoft.com/dotnet/standard/base-types/best-practices-regex#use-time-out-values (match timeouts)
  https://github.com/google/re2/wiki/WhyRE2 (linear-time guarantee; no backreferences or lookaround)
  https://pkg.go.dev/regexp (Go's standard regexp is RE2 syntax and runs in time linear in the input)
  https://github.com/dlclark/regexp2 (backtracking .NET-compatible engine for Go; MatchTimeout)
  https://docs.python.org/3/library/re.html (atomic groups and possessive quantifiers since Python 3.11)
  https://v8.dev/blog/non-backtracking-regexp (V8's experimental linear-time engine, --enable-experimental-regexp-engine and the /l flag)
  J. Davis et al., "The impact of regular expression denial of service (ReDoS) in practice", ESEC/FSE 2018 (super-linear regexes in thousands of npm and PyPI modules)
  Timings in Summary (Dec 2026, CPython 3.13, ^([a-zA-Z0-9]+\s?)*$ on n letters plus !): 20 letters 0.05 s, 22 0.19 s, 24 0.76 s, 25 1.5 s; 30, 40 and 50 letters are extrapolated by doubling per letter (about 50 s, 14 hours, 1.6 years).
  Timings in the examples were measured on CPython 3, Node 22, OpenJDK 21, Go 1.x + regexp2 1.12 and libstdc++ std::regex; Java 21 defuses the classic (a+)+ shape but not the quadratic trim.
-->
# CWE-1333
order: 33
name: Inefficient Regular Expression Complexity
short: ReDoS (Regex Denial of Service)
category: Info & Resources

## Summary
Here is a regex that checks a display name, letters and digits with an optional space after each word: `^([a-zA-Z0-9]+\s?)*$`. It passes code review. It passes every test. Now someone enters 40 letters and an exclamation mark, and the server is busy for about 14 hours. That is **ReDoS**, regular expression denial of service: a short text that sends the regex engine on an endless errand.

To see why, picture a very diligent assistant who has to divide 30 guests into groups, in a row, so that everyone gets a seat. The last guest, `!`, isn't on the list and can't sit anywhere. You would spot that at once. The assistant doesn't. They try one big group: no luck, `!` is still standing. Then 29 and 1. Then 28 and 2, then 28 and 1 and 1, and so on through every possible division, checking each time whether `!` has a seat *now*.

Most regex engines work like this assistant: Python's `re`, JavaScript, Java, .NET, PCRE and C++'s `std::regex`. They are called **backtracking** engines. When one way of matching fails, they back up and try the next, and they only give up after trying them all. In the pattern above, `+` can take any number of letters, `*` can repeat the group any number of times, and the space in between is optional. So 30 letters can be divided in 2^29 ways, about 537 million.

Every extra letter doubles the work. With Python's `re` on an ordinary machine, 20 letters plus `!` took a twentieth of a second and 25 took a second and a half. Keep doubling and you get about a minute for 30 letters, 14 hours for 40 and a year and a half for 50. Without the `!` it's instant, because the first attempt succeeds and the engine stops. That's why your tests never notice: ReDoS needs text that *almost* matches.

**Three shapes to look out for.** First, a repeat inside a repeat, where both can match the same characters: `(a+)+` or `(\w+\s?)*`. Second, overlapping alternatives inside a repeat: `(\d|\d\d)+`. Both are *exponential*, like the example. Third, several "match anything" parts in a row: `.*.*=.*`. That one is only *polynomial*, so it needs a longer text, but a few tens of thousands of characters will do. (Some engines recognise a few of these shapes and finish early. None recognises them all.)

There is also a shortcut for the attacker. If your code turns user input *into* a regex, such as `new RegExp(q)` in a search box or a MongoDB `$regex` filter built from a query parameter, they don't need to find a bad pattern in your code. They bring their own, for example `(.*.*)*!`.

## Impact
The result is denial of service without the usual botnet: one laptop and a few hundred bytes will do. In Node.js, a single request is enough, because the one thread that serves *everybody* is busy counting groups. In servers with a pool of threads or workers (Java, .NET, most Python setups), each bad request takes one worker out, so ten workers need ten requests. The slow pattern is often somewhere nobody thinks of as handling input: a router, a header parser, a log processor or a firewall rule.

Nobody even has to attack you. On 20 July 2016, Stack Overflow went down for 34 minutes because of the **space bar**. A post contained about 20,000 whitespace characters in a row, and the site trimmed text with `^[\s\u200c]+|[\s\u200c]+$`. (`\u200c` is an invisible character.) The second half asks "does the text end after these spaces?" Starting from the first space, the engine walked 20,000 steps, met a non-space and failed. Then it started from the second space and walked 19,999. Then the third. That adds up to about 200 million steps. The post was listed on the home page, and the load balancer used the home page to check whether servers were healthy. So it took them out of service. Finding the cause took 10 minutes, writing the fix 14 and rolling it out 10. The fix was to replace the regex with a plain substring function.

Three years later it was Cloudflare's turn. On 2 July 2019, a new rule for its web application firewall contained `.*(?:.*=.*)`, and processors across its worldwide network hit 100%. For about 27 minutes, visitors to sites behind Cloudflare got error pages, courtesy of the thing meant to keep those sites safe. Libraries have the same problem: path-to-regexp, the route matcher behind Express, had ReDoS advisories in 2024 (CVE-2024-45296) and again in 2026 (CVE-2026-4923).

## Prevention
- **Never build a regex from user input.** A plain substring search (`includes`, `contains`, `in`) is usually what the feature needed anyway. If you really need a pattern, escape the input first (`re.escape`, `Pattern.quote`, `Regex.Escape`, or `RegExp.escape` in Node 24+ and current browsers).
- **Leave only one way to match.** Replace `(\w+\s?)*` with `\w+(?:\s\w+)*`, where each repeat must start with a separator, so there is nothing to regroup. Avoid repeats inside repeats, overlapping alternatives and several `.*` in a row. Prefer `[^=]*=` to `.*=`.
- **Use a linear-time engine where you can**: Go's standard `regexp`, RE2 (`google-re2` for Python, `re2` for Node, RE2/J for Java, RE2 for C++), Rust's `regex`, or `RegexOptions.NonBacktracking` in .NET 7+. They give up backreferences and lookaround and guarantee the running time in return.
- **Limit the input length before the regex runs.** This works well against polynomial patterns: a trim that stalls on 20,000 spaces is harmless on 200. It does *not* rescue an exponential pattern, where 30 characters already take about a minute. Fix the pattern too.
- If you must keep a backtracking engine, set a match timeout (`matchTimeout` in .NET, `MatchTimeout` in Go's `regexp2`). You can also forbid backing up into a group, with atomic groups (`(?>…)` in Java, .NET, PCRE and Python 3.11+) or possessive quantifiers (`*+` and `++` in the same engines except .NET).
- Don't write a regex for something that already has a parser: URLs, email addresses, HTTP headers. For trimming, use `strip()` or `trim()`.
- Test patterns with text that *almost* matches, and let a tool help: the recheck checker, or the `no-super-linear-backtracking` rule in `eslint-plugin-regexp`. Keep regex-heavy dependencies such as routers and user-agent parsers up to date.

## Quiz
Q: `^([a-z0-9]+-?)*$` is instant on 30 letters `a`, but takes about a minute in Python on the same 30 letters followed by `!`. Why?
- [ ] The `!` is a special character that needs escaping
- [x] With `!` no attempt can succeed, so the engine tries every way of dividing the letters into groups
- [ ] 31 characters is just over the engine's fast-path limit
- [ ] The engine has to compile the pattern again for unexpected characters
> A backtracking engine stops at the first success, and without the `!` the very first attempt succeeds. With it, all 2^29 divisions fail, and the engine checks each one. The `!` has no special meaning in the text being tested, any character outside the pattern would do the same, and there is no magic length: 25 letters are slow too, just less so. When you test a pattern, include text that fails at the very end.

Q: You need to fix `^(\w+\s?)*$` (words separated by a space). Which version removes the catastrophic backtracking?
- [ ] `^(\w+\s?)+$`
- [ ] `^(\w+?\s?)*?$`
- [ ] `^(\w{1,40}\s?)*$`
- [x] `^\w+(?:\s\w+)*$`
> In the correct version every repeat must start with a whitespace character, so a run of letters can't be divided at all. Swapping `*` for `+` still leaves a repeat inside a repeat. Lazy quantifiers try the same divisions in a different order, and when nothing matches, order doesn't help. `{1,40}` limits each *group*, not the number of ways to make groups. (We timed all four on 22 letters plus `!`: the three wrong ones took a fifth of a second each, the right one about a millionth.)

Q: A Node.js API runs `items.filter(i => new RegExp(req.query.q, "i").test(i.name))`. What is the best fix?
- [x] Compare plain text with `i.name.toLowerCase().includes(q.toLowerCase())`, and limit the length of `q`
- [ ] Wrap it in `try`/`catch`, so bad patterns can't crash the server
- [ ] Limit `q` to 20 characters and keep the regex
- [ ] Make the handler `async`, so other requests can continue meanwhile
> `(.*.*)*!` is a perfectly valid pattern, so `catch` never gets anything to catch, and it's 8 characters long, so it fits any limit you'd be willing to set. `async` doesn't move work to another thread: the regex still occupies the only one, and everyone waits. With `includes`, the input is only ever text, and there is nothing to backtrack.

Q: Stack Overflow's trim regex `^[\s\u200c]+|[\s\u200c]+$` has no repeat inside a repeat. Why did 20,000 spaces in the middle of a post bring it down?
- [ ] The `|` makes the engine run both halves at once, which doubles the time per character
- [ ] `\u200c` switches the engine to a slow Unicode mode
- [x] From each space, the engine scanned the rest of the run, found that the text didn't end there, and started again from the next space
- [ ] 20,000 characters is simply too much text for a regex
> 20,000 + 19,999 + 19,998 and so on is about 200 million steps. That is quadratic, not exponential, and still enough to stop a site. The `|` only adds a second option to try, and `\u200c` is an ordinary character to the engine. Length alone isn't the problem either: a well-behaved pattern reads 20,000 characters in one quick pass. A loop from each end, or the built-in `trim`, does exactly that.

Q: Your team can't review every regex its developers will ever write. Which measure *guarantees* that none of them can backtrack catastrophically?
- [ ] Compiling each regex once and reusing it
- [ ] Requiring `^` and `$` in every pattern
- [ ] Rejecting any input longer than 100 characters
- [x] Running them all on a linear-time engine such as RE2 or Go's `regexp`
> Linear-time engines never backtrack. They follow all the possibilities at once in a single pass, so no pattern can send them on the endless errand. Reusing a compiled regex saves compile time, not matching time. Anchors don't remove any of the ways to divide the text, and `$` is often what makes the match fail. A 100-character limit does tame polynomial patterns, but the example at the top of this lesson needs only 40.
