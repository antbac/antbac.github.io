# CWE-1385
applicability: native
context: ASP.NET Core minimal API

## Vulnerable
```csharp
var app = builder.Build();
app.UseAuthentication();
>>> app.UseWebSockets();   // WebSocketOptions.AllowedOrigins is empty: every origin allowed

app.Map("/ws/notifications", async (HttpContext ctx, NotificationHub hub) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest || ctx.User.Identity?.IsAuthenticated != true)
        return Results.BadRequest();
    using var socket = await ctx.WebSockets.AcceptWebSocketAsync();
    await hub.StreamAsync(ctx.User, socket);
    return Results.Empty;
});
```

## Secure
```csharp
var app = builder.Build();
app.UseAuthentication();
+++ var wsOptions = new WebSocketOptions();
+++ wsOptions.AllowedOrigins.Add("https://app.example.com");
+++ app.UseWebSockets(wsOptions);   // other origins get 403 before the handler runs

app.Map("/ws/notifications", async (HttpContext ctx, NotificationHub hub) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest || ctx.User.Identity?.IsAuthenticated != true)
        return Results.BadRequest();
    using var socket = await ctx.WebSockets.AcceptWebSocketAsync();
    await hub.StreamAsync(ctx.User, socket);
    return Results.Empty;
});
```

## Why
With no `AllowedOrigins`, the WebSockets middleware accepts handshakes from any origin. The cookie authentication sees a valid user, so a page on any website can stream that user's notifications.

## Fix
Once `AllowedOrigins` has entries, the middleware answers a handshake from any other origin with `403`, before the endpoint runs and before the socket is accepted.
