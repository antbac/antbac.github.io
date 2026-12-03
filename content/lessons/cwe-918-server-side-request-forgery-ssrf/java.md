# CWE-918
applicability: native
context: java.net.http.HttpClient

## Vulnerable
```java
@PostMapping("/preview")
public String preview(@RequestBody PreviewRequest req) throws Exception {
>>>     HttpRequest request = HttpRequest.newBuilder(URI.create(req.url())).build();
    return extractTitle(client.send(request, BodyHandlers.ofString()).body());
}
```

## Secure
```java
private final HttpClient client = HttpClient.newBuilder()
+++         .followRedirects(HttpClient.Redirect.NEVER)
        .connectTimeout(Duration.ofSeconds(5)).build();

static boolean isPublic(URI uri) throws UnknownHostException {
    if (!Set.of("http", "https").contains(uri.getScheme()) || uri.getHost() == null) return false;
    for (InetAddress a : InetAddress.getAllByName(uri.getHost())) {
+++         if (a.isLoopbackAddress() || a.isSiteLocalAddress() || a.isLinkLocalAddress()
+++                 || a.isAnyLocalAddress() || a.isMulticastAddress()
+++                 || (a instanceof Inet6Address && (a.getAddress()[0] & 0xFE) == 0xFC)) {
            return false;                     // private, loopback, 169.254.x.x, fc00::/7 ...
        }
    }
    return true;
}

@PostMapping("/preview")
public String preview(@RequestBody PreviewRequest req) throws Exception {
    URI uri = URI.create(req.url());
+++     if (!isPublic(uri)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
    HttpRequest request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5)).build();
    return extractTitle(client.send(request, BodyHandlers.ofString()).body());
}
```

## Why
The server fetches any URL, including `http://169.254.169.254/latest/meta-data/` (cloud credentials) and internal-only services.

## Fix
Allow only http(s), resolve and reject internal address ranges, and don't follow redirects. Prefer an allow-list of hosts when the feature permits it; pin the validated IP or use an egress proxy to rule out DNS rebinding.
