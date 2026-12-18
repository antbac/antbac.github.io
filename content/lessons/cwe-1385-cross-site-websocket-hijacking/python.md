# CWE-1385
applicability: native
context: FastAPI / Starlette + SessionMiddleware

## Vulnerable
```python
@app.websocket("/ws/terminal")
async def terminal(websocket: WebSocket):
    user = websocket.session.get("user")        # from the session cookie
    if not user or not user["is_admin"]:
        await websocket.close(code=1008)
        return
>>>     await websocket.accept()
    while True:
        command = await websocket.receive_text()
        await websocket.send_text(await run_admin_command(user, command))
```

## Secure
```python
+++ ALLOWED_ORIGINS = {"https://admin.example.com"}

@app.websocket("/ws/terminal")
async def terminal(websocket: WebSocket):
+++     if websocket.headers.get("origin") not in ALLOWED_ORIGINS:
+++         await websocket.close(code=1008)   # refuses the handshake with 403
+++         return
    user = websocket.session.get("user")
    if not user or not user["is_admin"]:
        await websocket.close(code=1008)
        return
    await websocket.accept()
    while True:
        command = await websocket.receive_text()
        await websocket.send_text(await run_admin_command(user, command))
```

## Why
The handler trusts the session cookie alone, and the browser sends that cookie no matter which page opened the socket. Starlette doesn't check the `Origin`, so any site an admin visits can run commands and read the output.

## Fix
The handshake is refused unless the browser says it comes from the admin front end. Closing before `accept()` makes the ASGI server (Uvicorn, for example) answer the upgrade with `403`, so a foreign page never gets a connection.
