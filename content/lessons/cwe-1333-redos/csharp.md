# CWE-1333
applicability: native
context: ASP.NET Core minimal API

## Vulnerable
```csharp
>>> static readonly Regex TagList = new(@"^(\w+\s*,?\s*)*$");

app.MapPost("/articles/{id}/tags", (int id, TagRequest req, ArticleStore store) =>
{
>>>     if (!TagList.IsMatch(req.Tags))
        return Results.BadRequest("Use a comma-separated list of words");
    store.SetTags(id, req.Tags.Split(',', StringSplitOptions.TrimEntries));
    return Results.NoContent();
});
```

## Secure
```csharp
+++ static readonly Regex TagList = new(@"^\w+(?:\s*,\s*\w+)*$",
+++     RegexOptions.NonBacktracking, TimeSpan.FromMilliseconds(100));

app.MapPost("/articles/{id}/tags", (int id, TagRequest req, ArticleStore store) =>
{
+++     if (req.Tags.Length > 500 || !TagList.IsMatch(req.Tags))
        return Results.BadRequest("Use a comma-separated list of words");
    store.SetTags(id, req.Tags.Split(',', StringSplitOptions.TrimEntries));
    return Results.NoContent();
});
```

## Why
In `(\w+\s*,?\s*)*` the comma and both spaces are optional, so a plain run of letters can be divided between repetitions in exponentially many ways. Thirty letters followed by `!` keeps a thread-pool thread busy for a very long time, and the regex has no timeout (the default is infinite).

## Fix
The rewritten pattern needs a comma between tags, so it can only match one way. `RegexOptions.NonBacktracking` (.NET 7+) runs it on an automaton whose time is linear in the input, the timeout throws `RegexMatchTimeoutException` instead of hanging if someone later changes the pattern or options, and the length check bounds the work.
