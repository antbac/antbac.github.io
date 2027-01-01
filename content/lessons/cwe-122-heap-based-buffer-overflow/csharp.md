# CWE-122
applicability: limited
context: Marshal / native interop

## Vulnerable
```csharp
public static IntPtr ToNativeUtf8(string s)
{
    byte[] bytes = Encoding.UTF8.GetBytes(s);
>>>     IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
    Marshal.Copy(bytes, 0, ptr, bytes.Length);
>>>     Marshal.WriteByte(ptr, bytes.Length, 0);      // NUL terminator: 1 byte past the end
    return ptr;
}
```

## Secure
```csharp
public static IntPtr ToNativeUtf8(string s)
{
+++     return Marshal.StringToCoTaskMemUTF8(s);       // allocates and terminates correctly
}

// Or, by hand:  IntPtr ptr = Marshal.AllocHGlobal(bytes.Length + 1);
```

## Why
The native heap block is exactly `bytes.Length` long, but the terminator is written at index `bytes.Length` — one byte past it. Off-by-one heap overflows corrupt allocator metadata.

## Fix
Use the framework's marshalling helpers, or include the terminator in the size calculation. Release the block with the matching function: `Marshal.FreeCoTaskMem` for `StringToCoTaskMemUTF8`, `Marshal.FreeHGlobal` for `AllocHGlobal`.
