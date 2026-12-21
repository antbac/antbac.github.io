# CWE-90
applicability: native
context: System.DirectoryServices (Active Directory)

## Vulnerable
```csharp
static string? FindUserDn(DirectoryEntry root, string username)
{
    using var searcher = new DirectorySearcher(root)
    {
>>>         Filter = $"(&(objectClass=user)(sAMAccountName={username}))",
        SizeLimit = 2,
    };
    searcher.PropertiesToLoad.Add("distinguishedName");
    using SearchResultCollection results = searcher.FindAll();
    return results.Count == 1 ? (string)results[0].Properties["distinguishedName"][0] : null;
}
```

## Secure
```csharp
static string EscapeLdapFilter(string value) =>
+++     string.Concat(value.Select(c => c switch
+++     {
+++         '\\' => @"\5c", '*' => @"\2a", '(' => @"\28", ')' => @"\29", '\0' => @"\00", '/' => @"\2f",
+++         _ => c.ToString(),
+++     }));

static string? FindUserDn(DirectoryEntry root, string username)
{
    using var searcher = new DirectorySearcher(root)
    {
+++         Filter = $"(&(objectClass=user)(sAMAccountName={EscapeLdapFilter(username)}))",
        SizeLimit = 2,
    };
    searcher.PropertiesToLoad.Add("distinguishedName");
    using SearchResultCollection results = searcher.FindAll();
    return results.Count == 1 ? (string)results[0].Properties["distinguishedName"][0] : null;
}
```

## Why
The interpolated string puts the username straight into the filter. In Active Directory, `adm*` finds accounts by prefix and `jdoe)(department=Fin*` tests an attribute of the attacker's choosing, so a sign-in page that responds differently for "found" and "not found" becomes a way to map the whole domain.

## Fix
`DirectorySearcher` has no parameterized filters and .NET has no built-in filter escaper, so escape the value yourself following RFC 4515: `\`, `*`, `(`, `)` and NUL become hex escapes, plus `/`, which Microsoft's ADSI documentation also lists for the filters `DirectorySearcher` sends. Because each character is looked at once, the backslashes the helper adds are never escaped again. The username can now only be compared as text. Keep the helper in one shared place and use it for every value that goes into a filter.
