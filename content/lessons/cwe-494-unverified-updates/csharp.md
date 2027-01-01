# CWE-494
applicability: native
context: Windows desktop app that updates itself (HttpClient, ECDSA from System.Security.Cryptography)

## Vulnerable
```csharp
async Task InstallUpdateAsync(Uri installerUrl)
{
    byte[] installer = await http.GetByteArrayAsync(installerUrl);
    string path = Path.Combine(privateDir, "setup.exe");
    await File.WriteAllBytesAsync(path, installer);

>>>     var signer = X509Certificate.CreateFromSignedFile(path);
>>>     if (!signer.Subject.Contains("Example Software"))
        throw new SecurityException("Installer is not signed by us");

    Process.Start(path, "/quiet");
}
```

## Secure
```csharp
async Task InstallUpdateAsync(Uri installerUrl)
{
    byte[] installer = await http.GetByteArrayAsync(installerUrl);
+++     byte[] signature = await http.GetByteArrayAsync(installerUrl + ".sig");

+++     using var releaseKey = ECDsa.Create();
+++     releaseKey.ImportFromPem(ReleasePublicKeyPem);   // compiled into the app
+++     if (!releaseKey.VerifyData(installer, signature, HashAlgorithmName.SHA256))
        throw new SecurityException("Installer is not signed by us");

    string path = Path.Combine(privateDir, "setup.exe");
    await File.WriteAllBytesAsync(path, installer);
    Process.Start(path, "/quiet");
}
```

## Why
This looks like a signature check, but `CreateFromSignedFile` only *reads* the certificate that is attached to the file. It doesn't check that the signature matches the contents, or that the certificate comes from a trusted authority. An attacker can change the program inside a genuine installer and leave the certificate where it is, or make their own certificate with "Example Software" in its name. Since .NET 9 the method is marked as obsolete.

## Fix
`VerifyData` does the actual mathematics: it returns `true` only if exactly these bytes were signed with the private key that belongs to the built-in public key. A certificate name plays no part in it. Make sure both sides use the same signature format: this overload expects the two numbers of the ECDSA signature side by side (IEEE P1363), while OpenSSL writes DER. For a DER signature, pass `DSASignatureFormat.Rfc3279DerSequence` as the fourth argument, or even genuine updates are refused. If you prefer Windows' own signatures (Authenticode), let Windows verify the file with `WinVerifyTrust`, and *then* also check that the signer is you, because a valid signature from somebody else is still somebody else's program. To stop old, genuinely signed installers as well, sign the version number together with the file's hash.
