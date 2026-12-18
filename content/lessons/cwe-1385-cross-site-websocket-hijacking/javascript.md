# CWE-1385
applicability: native
context: Node.js http + ws + express-session

## Vulnerable
```javascript
const wss = new WebSocketServer({ noServer: true });

server.on("upgrade", (req, socket, head) => {
  sessionParser(req, {}, () => {
    if (!req.session.userId) return socket.destroy();
>>>     wss.handleUpgrade(req, socket, head, (ws) => {
      ws.on("message", async (msg) => {
        ws.send(JSON.stringify(await chat.handle(req.session.userId, msg)));
      });
    });
  });
});
```

## Secure
```javascript
const wss = new WebSocketServer({ noServer: true });
+++ const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);

server.on("upgrade", (req, socket, head) => {
+++   if (!ALLOWED_ORIGINS.has(req.headers.origin)) {
+++     socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
+++     return;
+++   }
  sessionParser(req, {}, () => {
    if (!req.session.userId) return socket.destroy();
    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.on("message", async (msg) => {
        ws.send(JSON.stringify(await chat.handle(req.session.userId, msg)));
      });
    });
  });
});
```

## Why
The upgrade handler only asks "is there a session cookie?". The `ws` library doesn't look at the `Origin` either, so a script on any website the user visits can open the socket, send chat messages as them and read their conversations.

## Fix
The upgrade is refused with `403` unless `Origin` is exactly the app's own origin. `Set.has` is an exact comparison, so look-alike origins and `null` don't pass.
