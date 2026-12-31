# CWE-307
applicability: native
context: Express + node-redis (second login step; the password was already correct)

## Vulnerable
```javascript
app.post("/login/totp", async (req, res) => {
  const userId = req.session.pendingUserId;
  if (!userId) return res.sendStatus(401);

>>>   req.session.tries = (req.session.tries ?? 0) + 1;
>>>   if (req.session.tries > 10) return res.sendStatus(429);

  const user = await db.users.findById(userId);
  if (!verifyTotp(user, String(req.body.code))) return res.sendStatus(401);
  await logIn(req, user);
  res.redirect("/");
});
```

## Secure
```javascript
app.post("/login/totp", async (req, res) => {
  const userId = req.session.pendingUserId;
  if (!userId) return res.sendStatus(401);

+++   const key = `totp-tries:${userId}`;
+++   const [tries] = await redis.multi().incr(key).expire(key, 86400, "NX").exec();
+++   if (tries > 10) return res.sendStatus(429);

  const user = await db.users.findById(userId);
  if (!verifyTotp(user, String(req.body.code))) return res.sendStatus(401);
+++   await redis.del(key);
  await logIn(req, user);
  res.redirect("/");
});
```

## Why
There is a limit, but it belongs to the session, and the attacker decides how many sessions there are. With the stolen password they log in again, get a new session with zero tries, and guess 10 more codes. Hundreds of sessions can do this at the same time. Microsoft's login had the same gap until 2024.

## Fix
The counter now belongs to the user and lives in Redis, so all sessions and all servers share it. `INCR` adds one and returns the new value in a single step, which means that parallel guesses each get their own number. `expire` with `NX` (Redis 7 and later) sets the 24 hours only once, so new guesses don't extend them. Ten a day is strict, but only someone with the correct password gets this far. A correct code clears the count, so the attacker gets new tries whenever the real user logs in. That's one more reason to email the user when the limit is reached: somebody probably knows their password.
