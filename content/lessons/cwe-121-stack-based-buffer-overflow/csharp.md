# CWE-121
applicability: limited
context: stackalloc in unsafe code

## Vulnerable
```csharp
public static unsafe string Normalize(string input)
{
    char* buf = stackalloc char[256];
    int i = 0;
    foreach (char c in input)
>>>         buf[i++] = char.ToLowerInvariant(c);      // > 256 chars smashes the stack
    return new string(buf, 0, i);
}
```

## Secure
```csharp
public static string Normalize(string input)
{
+++     Span<char> buf = input.Length <= 256
+++         ? stackalloc char[256]                    // small: stack
+++         : new char[input.Length];                 // large: heap
    int i = 0;
    foreach (char c in input)
        buf[i++] = char.ToLowerInvariant(c);        // Span indexing is bounds-checked
    return new string(buf[..i]);
}
```

## Why
A pointer to `stackalloc` memory has no length. Input longer than 256 characters overwrites the stack frame, including the return address — a true stack buffer overflow in C#.

## Fix
Assign `stackalloc` to a `Span<T>` (safe, no `unsafe` keyword needed) and fall back to the heap for large inputs.
