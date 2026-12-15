# CWE-918
applicability: native
context: Express + fetch

## Vulnerable
```javascript
app.post("/preview", express.json(), async (req, res) => {
>>>   const page = await fetch(req.body.url);
  res.json({ title: extractTitle(await page.text()) });
});
```

## Secure
```javascript
import dns from "node:dns/promises";
import ipaddr from "ipaddr.js";

async function isPublicUrl(raw) {
  try {
    const url = new URL(raw);
    if (!["http:", "https:"].includes(url.protocol)) return false;
    const addrs = await dns.lookup(url.hostname, { all: true });
+++     return addrs.every(({ address }) => ipaddr.process(address).range() === "unicast");
  } catch {
    return false;
  }
}

app.post("/preview", express.json(), async (req, res) => {
+++   if (!(await isPublicUrl(req.body.url))) return res.sendStatus(400);
+++   const page = await fetch(req.body.url, { redirect: "manual", signal: AbortSignal.timeout(5000) });
  res.json({ title: extractTitle(await page.text()) });
});
```

## Why
The server will fetch `http://169.254.169.254/...` (cloud credentials), `http://localhost:9200/` or any internal host on the attacker's behalf.

## Fix
Allow only http(s), resolve the hostname and reject loopback/private/link-local ranges (`range() === "unicast"` means public), and don't follow redirects blindly. To defeat DNS rebinding completely, pin the connection to the validated IP or use an egress proxy.
