# CWE-94
applicability: native
context: Spring Expression Language (SpEL)

## Vulnerable
```java
private static final ExpressionParser PARSER = new SpelExpressionParser();

@PostMapping("/calc")
public Object calc(@RequestBody String expression) {
>>>     return PARSER.parseExpression(expression).getValue();
}
```

## Secure
```java
private static final ExpressionParser PARSER = new SpelExpressionParser();
private static final EvaluationContext CONTEXT =
+++         SimpleEvaluationContext.forReadOnlyDataBinding().build();   // no types, no method calls
private static final Pattern ARITHMETIC = Pattern.compile("[0-9+\\-*/(). ]{1,200}");

@PostMapping("/calc")
public Object calc(@RequestBody String expression) {
+++     if (!ARITHMETIC.matcher(expression).matches()) {
+++         throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
+++     }
+++     return PARSER.parseExpression(expression).getValue(CONTEXT);
}
```

## Why
The default SpEL context allows type references and method calls: `T(java.lang.Runtime).getRuntime().exec('id')` executes a command. Expression-language injection caused several critical Spring CVEs.

## Fix
Never evaluate user input with the full `StandardEvaluationContext`. Use `SimpleEvaluationContext` (which blocks types, constructors and bean references) plus a strict allow-list — or a dedicated math parser.
