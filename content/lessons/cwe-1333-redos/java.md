# CWE-1333
applicability: native
context: Spring Boot comment service

## Vulnerable
```java
>>> private static final Pattern EDGE_SPACE = Pattern.compile("^[\\s\\u200c]+|[\\s\\u200c]+$");

public Comment create(String postId, String body) {
>>>     String text = EDGE_SPACE.matcher(body).replaceAll("");
    return comments.save(new Comment(postId, text));
}
```

## Secure
```java
private static final int MAX_BODY = 30_000;

private static boolean isSpace(char c) {
    return Character.isWhitespace(c) || c == '\u200c';
}

public Comment create(String postId, String body) {
+++     if (body.length() > MAX_BODY) throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE);
    int start = 0, end = body.length();
+++     while (start < end && isSpace(body.charAt(start))) start++;
+++     while (end > start && isSpace(body.charAt(end - 1))) end--;
    return comments.save(new Comment(postId, body.substring(start, end)));
}
```

## Why
This is the regex behind Stack Overflow's 2016 outage. On a body with a long run of spaces followed by a non-space, `[\s\u200c]+$` is tried at every position in the run, and each try scans to the end of the run before failing. That is quadratic: 40,000 spaces between two other characters took a few seconds on Java 21, and the body size is unlimited.

## Fix
Two loops, one from each end, trim in linear time with no regex at all (`String.strip()` does the same for plain whitespace). The size limit keeps every request's work bounded. Modern JDKs defuse some exponential shapes such as `(a+)+`, but they cannot help with polynomial patterns like this one.
