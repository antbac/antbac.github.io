# CWE-918
applicability: native
context: HttpClient + SocketsHttpHandler

## Vulnerable
```csharp
app.MapPost("/preview", async (PreviewRequest req, HttpClient http) =>
{
>>>     var html = await http.GetStringAsync(req.Url);
    return Results.Ok(new { title = ExtractTitle(html) });
});
```

## Secure
```csharp
static bool IsPublic(IPAddress ip)
{
    if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
    if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6UniqueLocal)
        return false;
    var b = ip.GetAddressBytes();
    return ip.AddressFamily != AddressFamily.InterNetwork || !(
        b[0] is 0 or 10 or 127 || b[0] >= 224 ||
        (b[0] == 169 && b[1] == 254) || (b[0] == 172 && b[1] is >= 16 and <= 31) ||
        (b[0] == 192 && b[1] == 168) || (b[0] == 100 && b[1] is >= 64 and <= 127));
}

var handler = new SocketsHttpHandler
{
    AllowAutoRedirect = false,
+++     ConnectCallback = async (ctx, ct) =>          // validate the IP we actually connect to
    {
        var addrs = await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct);
+++         if (addrs.Length == 0 || !addrs.All(IsPublic))
+++             throw new HttpRequestException("Destination not allowed");
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        await socket.ConnectAsync(addrs[0], ctx.DnsEndPoint.Port, ct);
        return new NetworkStream(socket, ownsSocket: true);
    }
};
var safeHttp = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
```

## Why
Users can make the server request `http://169.254.169.254/` (cloud metadata), `http://localhost:8080/admin` or any internal host.

## Fix
Checking the IP inside `ConnectCallback` validates the address the socket really connects to, which also defeats DNS-rebinding tricks. Disable automatic redirects and restrict schemes to http/https.
