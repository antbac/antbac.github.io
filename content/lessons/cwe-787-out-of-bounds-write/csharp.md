# CWE-787
applicability: limited
context: unsafe pointers

## Vulnerable
```csharp
private readonly byte[] _record = new byte[16];

public unsafe void SetField(int offset, ReadOnlySpan<byte> value)
{
    fixed (byte* p = _record)
    {
        for (int i = 0; i < value.Length; i++)
>>>             p[offset + i] = value[i];          // no bounds check on raw pointers
    }
}
```

## Secure
```csharp
private readonly byte[] _record = new byte[16];

public void SetField(int offset, ReadOnlySpan<byte> value)
{
+++     if ((uint)offset > (uint)_record.Length || value.Length > _record.Length - offset)
+++         throw new ArgumentOutOfRangeException(nameof(offset));
+++     value.CopyTo(_record.AsSpan(offset));       // Span is bounds-checked
}
```

## Why
Inside `unsafe` code the CLR doesn't check pointer arithmetic. A large `offset` writes beyond the array into the managed heap, corrupting other objects.

## Fix
Use `Span<T>`, which is bounds-checked and still fast, and validate offset + length explicitly. Keep `unsafe` out of code that handles untrusted input.
