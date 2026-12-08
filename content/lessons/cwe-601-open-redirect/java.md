# CWE-601
applicability: native
context: Spring MVC

## Vulnerable
```java
@PostMapping("/login")
public String login(@RequestParam String username, @RequestParam String password,
                    @RequestParam(defaultValue = "/") String next, HttpSession session) {
    User user = auth.authenticate(username, password);
    if (user == null) return "login";
    session.setAttribute("userId", user.getId());
>>>     return "redirect:" + next;
}
```

## Secure
```java
/** Returns next only if it is a path on this site, otherwise "/". */
static String safeNext(String next) {
+++     if (next == null || !next.startsWith("/") || next.startsWith("//")
+++             || next.chars().anyMatch(c -> c == '\\' || c < 0x20 || c == 0x7f)) {
        return "/";
    }
    return next;
}

@PostMapping("/login")
public String login(@RequestParam String username, @RequestParam String password,
                    @RequestParam(defaultValue = "/") String next, HttpSession session) {
    User user = auth.authenticate(username, password);
    if (user == null) return "login";
    session.setAttribute("userId", user.getId());
+++     return "redirect:" + safeNext(next);
}
```

## Why
`"redirect:" + next` redirects to any absolute URL, so `?next=https://evil.example/login` sends the user off-site right after a genuine login.

## Fix
Only local paths pass: a single leading `/`, with no `//`, backslash or control character that a browser could turn into a link to another host.
