# CWE-121
applicability: limited
context: Recursive tree walking (Jackson)

## Vulnerable
```java
int depth(JsonNode node) {
    int max = 0;
    for (JsonNode child : node.path("children")) {
>>>         max = Math.max(max, depth(child));
    }
    return max + 1;
}
```

## Secure
```java
private static final int MAX_DEPTH = 64;

int depth(JsonNode root) {
    int best = 0;
    Deque<Map.Entry<JsonNode, Integer>> stack = new ArrayDeque<>();
    stack.push(Map.entry(root, 1));
    while (!stack.isEmpty()) {                       // explicit stack, no recursion
        var entry = stack.pop();
        int d = entry.getValue();
+++         if (d > MAX_DEPTH) {
+++             throw new IllegalArgumentException("document nested too deeply");
+++         }
        best = Math.max(best, d);
        for (JsonNode child : entry.getKey().path("children")) {
            stack.push(Map.entry(child, d + 1));
        }
    }
    return best;
}
```

## Why
Java can't smash its stack, but deep recursion on attacker-shaped input throws `StackOverflowError` — an `Error`, so a `catch (Exception e)` doesn't see it, and it can kill the thread (related to CWE-674).

## Fix
Use iteration with an explicit depth limit. Jackson 2.15+ also caps nesting depth by default (`StreamReadConstraints`) — keep that limit low.
