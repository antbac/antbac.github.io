# CWE-1336
applicability: native
context: ASP.NET Core + RazorLight e-mail rendering

## Vulnerable
```csharp
public async Task<string> RenderInviteAsync(Invite invite)
{
    // invite.Message is typed by the person sending the invitation
>>>     string template = "<p>@Model.SenderName invited you:</p><p>" + invite.Message + "</p>";
>>>     return await _razor.CompileRenderStringAsync($"invite-{invite.Id}", template, invite);
}
```

## Secure
```csharp
+++ private const string InviteTemplate =
+++     "<p>@Model.SenderName invited you:</p><p>@Model.Message</p>";

public async Task<string> RenderInviteAsync(Invite invite)
{
+++     return await _razor.CompileRenderStringAsync("invite", InviteTemplate, invite);
}
```

## Why
RazorLight compiles the template string into C# and runs it. A message of `@System.Diagnostics.Process.Start("sh", "-c id")` becomes a line of C# code in the compiled template and starts a process on the server. A new cache key per invite also means a fresh compilation every time.

## Fix
There is one constant template, compiled once under a fixed key. The message is read from the model with `@Model.Message`, which Razor HTML-encodes on output, so it can never become code or markup.
