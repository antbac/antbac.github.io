# CWE-915
applicability: native
context: Express + Mongoose

## Vulnerable
```javascript
app.patch("/api/me", requireLogin, async (req, res) => {
>>>   const user = await User.findByIdAndUpdate(req.user.id, req.body, {
    new: true,
    runValidators: true,
  });
  res.json(user);
});
```

## Secure
```javascript
app.patch("/api/me", requireLogin, async (req, res) => {
+++   const { displayName, bio, avatarUrl } = req.body;          // allowlist
+++   const update = Object.fromEntries(
+++     Object.entries({ displayName, bio, avatarUrl }).filter(([, v]) => v !== undefined)
+++   );
  const user = await User.findByIdAndUpdate(req.user.id, { $set: update }, {
    new: true,
    runValidators: true,
  });
  res.json({ displayName: user.displayName, bio: user.bio, avatarUrl: user.avatarUrl });
});
```

## Why
`req.body` goes straight into the update, so the attacker chooses which fields change: `{"role": "admin"}`, `{"emailVerified": true}`, or even operators such as `{"$set": {"credits": 99999}}`. `runValidators` only checks that the *values* are valid for each field, not whether this user may change that field.

## Fix
Only the three profile fields are picked out of the body; any other key is ignored. The response is also trimmed to those fields, so it no longer reveals names like `role` for an attacker to try. Mongoose's `strict` mode doesn't help here, because `role` is a real field in the schema.
