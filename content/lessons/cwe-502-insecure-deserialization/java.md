# CWE-502
applicability: native
context: Java serialization

## Vulnerable
```java
@PostMapping("/session/restore")
public String restore(@RequestBody byte[] body) throws Exception {
>>>     try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(body))) {
>>>         UiState state = (UiState) in.readObject();
        return state.theme();
    }
}
```

## Secure
```java
public record UiState(String theme) {}

private final ObjectMapper mapper = new ObjectMapper();   // no default typing enabled

@PostMapping("/session/restore")
public String restore(@RequestBody String body) throws IOException {
+++     UiState state = mapper.readValue(body, UiState.class);   // plain data into a fixed type
+++     return "dark".equals(state.theme()) ? "dark" : "light";
}

// If native serialization is unavoidable, install an allow-list filter:
// in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.UiState;!*"));
```

## Why
`readObject` instantiates whatever classes the stream names *before* the cast runs. Gadget chains in common libraries (e.g. Commons Collections) turn that into remote code execution.

## Fix
Use a data format such as JSON bound to a specific class, without polymorphic "default typing". If you must use Java serialization, restrict classes with an `ObjectInputFilter`.
