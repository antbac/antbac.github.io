# CWE-346
applicability: native
context: local MCP server for an AI assistant (MCP Python SDK 1.x, FastMCP)

## Vulnerable
```python
NOTES = Path.home() / "notes"

mcp = FastMCP(
    "notes",
    host="127.0.0.1",
    port=8000,
    transport_security=TransportSecuritySettings(
>>>         enable_dns_rebinding_protection=False,  # fixes "Invalid Host header"
    ),
)

@mcp.tool()
def search_notes(word: str) -> list[str]:
    """Return all notes that contain a word."""
    texts = (p.read_text() for p in NOTES.glob("*.md"))
    return [t for t in texts if word in t]

mcp.run(transport="streamable-http")
```

## Secure
```python
NOTES = Path.home() / "notes"

mcp = FastMCP(
    "notes",
    host="127.0.0.1",
    port=8000,
    transport_security=TransportSecuritySettings(
+++         enable_dns_rebinding_protection=True,
+++         allowed_hosts=["127.0.0.1:8000", "localhost:8000", "devbox:8000"],
+++         allowed_origins=["http://localhost:8000", "http://devbox:8000"],
    ),
)

@mcp.tool()
def search_notes(word: str) -> list[str]:
    """Return all notes that contain a word."""
    texts = (p.read_text() for p in NOTES.glob("*.md"))
    return [t for t in texts if word in t]

mcp.run(transport="streamable-http")
```

## Why
Somebody called the server by a name it didn't know (`devbox`, an alias for this computer in their hosts file), got the error "Invalid Host header" and switched the check off. Now the server answers to *every* name, including `evil.example`. A web page whose domain has been pointed at `127.0.0.1` can call `search_notes` and read the result. The server has no login, because "it only runs locally".

## Fix
The check is on again, and the missing name is on the list. A request with any other `Host` gets the status `421` before a tool can run. Since version 1.23.0 `FastMCP` does this by itself when `host` is `127.0.0.1` or `localhost` and you leave `transport_security` out; you need the list only for additional names. If your assistant can start the server itself, use `transport="stdio"` instead: then there is no port that a web page could reach.
