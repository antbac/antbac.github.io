# CWE-346
applicability: native
context: desktop app with a local web interface (com.sun.net.httpserver)

## Vulnerable
```java
class LocalOnly extends Filter {
    @Override
    public void doFilter(HttpExchange ex, Chain chain) throws IOException {
        String host = ex.getRequestHeaders().getFirst("Host");
>>>         if (host == null || !host.startsWith("localhost")) {
            ex.sendResponseHeaders(403, -1);
            ex.close();
            return;
        }
        chain.doFilter(ex);
    }

    @Override
    public String description() { return "Only answers to localhost"; }
}
```

## Secure
```java
class LocalOnly extends Filter {
+++     private static final Set<String> HOSTS = Set.of("localhost:8090", "127.0.0.1:8090");

    @Override
    public void doFilter(HttpExchange ex, Chain chain) throws IOException {
        String host = ex.getRequestHeaders().getFirst("Host");
+++         if (host == null || !HOSTS.contains(host)) {
            ex.sendResponseHeaders(403, -1);
            ex.close();
            return;
        }
        chain.doFilter(ex);
    }

    @Override
    public String description() { return "Only answers to localhost"; }
}
```

## Why
The right header is checked, but only its first nine letters. Mallory owns `evil.example`, so she can create any name below it, including `localhost.evil.example`. She points it at her own server first and at `127.0.0.1` a moment later. The browser sends `Host: localhost.evil.example:8090`, and that does start with `localhost`.

## Fix
The whole value, name and port, must be one of two known ones. `endsWith` and `contains` have similar holes, so don't look for a better pattern: list the names. Add the filter to *every* context of the server (`context.getFilters().add(new LocalOnly())`), because a context without it is still open.
