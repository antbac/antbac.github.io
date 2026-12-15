# CWE-416
applicability: limited
context: Object pool reuse

## Vulnerable
```javascript
const pool = [];
const acquire = () => pool.pop() ?? { userId: null, data: Buffer.alloc(64 * 1024) };
const release = (ctx) => pool.push(ctx);

app.post("/upload", requireLogin, async (req, res) => {
  const ctx = acquire();
  ctx.userId = req.user.id;
  await readBodyInto(req, ctx.data);
>>>   release(ctx);                               // returned to the pool too early
  await audit.log(req.user.id);                // other requests run during this await
>>>   await saveForUser(ctx.userId, ctx.data);    // ctx may now hold another user's data
  res.sendStatus(201);
});
```

## Secure
```javascript
app.post("/upload", requireLogin, async (req, res) => {
  const ctx = acquire();
  try {
    ctx.userId = req.user.id;
    await readBodyInto(req, ctx.data);
    await audit.log(req.user.id);
    await saveForUser(ctx.userId, ctx.data);
    res.sendStatus(201);
  } finally {
+++     ctx.userId = null;
+++     ctx.data.fill(0);
+++     release(ctx);                             // only after the last use
  }
});
```

## Why
The garbage collector prevents classic use-after-free, but an object pool brings the pattern back: after `release`, the object can be handed to another request while this one still uses it — mixing or leaking users' data.

## Fix
Release pooled objects only after their final use (a `finally` block makes that structural), and wipe them before reuse.
