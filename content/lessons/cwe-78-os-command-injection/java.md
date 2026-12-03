# CWE-78
applicability: native
context: Spring MVC + ProcessBuilder

## Vulnerable
```java
@GetMapping("/ping")
public String ping(@RequestParam String host) throws IOException {
>>>     Process p = new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start();
    return new String(p.getInputStream().readAllBytes());
}
```

## Secure
```java
private static final Pattern HOSTNAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9.-]{0,252}");

@GetMapping("/ping")
public String ping(@RequestParam String host) throws IOException {
+++     if (!HOSTNAME.matcher(host).matches()) {
+++         throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
+++     }
+++     Process p = new ProcessBuilder("ping", "-c", "1", "--", host).start();
    return new String(p.getInputStream().readAllBytes());
}
```

## Why
`sh -c` interprets the whole string, so `?host=x;id` runs `id`. (`Runtime.exec(String)` doesn't use a shell but splits on spaces, which is also easy to misuse.)

## Fix
Pass each argument separately to `ProcessBuilder` without a shell, validate against an allow-list, and use `--` before user input.
