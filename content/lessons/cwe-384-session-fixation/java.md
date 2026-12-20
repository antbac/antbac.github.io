# CWE-384
applicability: native
context: Jakarta Servlet login

## Vulnerable
```java
@Override
protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    User user = users.verifyPassword(req.getParameter("email"), req.getParameter("password"));
    if (user == null) {
        resp.sendError(HttpServletResponse.SC_UNAUTHORIZED);
        return;
    }
>>>     HttpSession session = req.getSession();
>>>     session.setAttribute("userId", user.getId());
    resp.sendRedirect("/dashboard");
}
```

## Secure
```java
@Override
protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    User user = users.verifyPassword(req.getParameter("email"), req.getParameter("password"));
    if (user == null) {
        resp.sendError(HttpServletResponse.SC_UNAUTHORIZED);
        return;
    }
    HttpSession session = req.getSession();
+++     req.changeSessionId();   // same session data, new JSESSIONID
    session.setAttribute("userId", user.getId());
    resp.sendRedirect("/dashboard");
}
```

## Why
`getSession()` returns the existing session if the request carried a `JSESSIONID`, including one an attacker planted with a link like `/login;jsessionid=...` or a cookie set from a sibling subdomain. Marking that session as logged in hands the attacker, who knows the ID, the victim's account.

## Fix
`HttpServletRequest.changeSessionId()` (Servlet 3.1+) gives the existing session a new ID and sends it to the browser, so the ID the attacker knows stops working before the user is stored. Spring Security does this automatically on login unless it is switched off with `sessionFixation().none()`. Also set `<tracking-mode>COOKIE</tracking-mode>` so IDs are never accepted from the URL.
