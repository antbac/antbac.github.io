# CWE-120
applicability: limited
context: unsafe Buffer.MemoryCopy

## Vulnerable
```csharp
private readonly byte[] _nameField = new byte[32];

public unsafe void SetName(byte[] name)
{
    fixed (byte* src = name)
    fixed (byte* dst = _nameField)
    {
>>>         Buffer.MemoryCopy(src, dst, name.Length, name.Length);   // "destination size" = source size
    }
}
```

## Secure
```csharp
private readonly byte[] _nameField = new byte[32];

public void SetName(ReadOnlySpan<byte> name)
{
+++     if (name.Length > _nameField.Length)
+++         throw new ArgumentException("name too long", nameof(name));
    _nameField.AsSpan().Clear();
+++     name.CopyTo(_nameField);           // throws instead of overflowing
}
```

## Why
`MemoryCopy` has a destination-size parameter precisely to prevent overflows — passing the *source* length defeats it, so a long name writes past the 32-byte field.

## Fix
Check sizes against the destination and use `Span<T>.CopyTo`, which throws if the destination is too small.
