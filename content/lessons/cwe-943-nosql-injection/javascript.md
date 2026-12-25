# CWE-943
applicability: native
context: Express + MongoDB Node.js driver

## Vulnerable
```javascript
app.use(express.json());

app.post("/reset-password", async (req, res) => {
  const { token, newPassword } = req.body;
>>>   const user = await users.findOne({ resetToken: token });
  if (!user) return res.status(400).send("Invalid or expired token");
  await users.updateOne(
    { _id: user._id },
    { $set: { passwordHash: await hashPassword(newPassword) }, $unset: { resetToken: "" } }
  );
  res.sendStatus(204);
});
```

## Secure
```javascript
app.use(express.json());

app.post("/reset-password", async (req, res) => {
  const { token, newPassword } = req.body;
+++   if (typeof token !== "string" || token === "" || typeof newPassword !== "string") {
+++     return res.sendStatus(400);
+++   }
  const user = await users.findOne({ resetToken: token });
  if (!user) return res.status(400).send("Invalid or expired token");
  await users.updateOne(
    { _id: user._id },
    { $set: { passwordHash: await hashPassword(newPassword) }, $unset: { resetToken: "" } }
  );
  res.sendStatus(204);
});
```

## Why
`express.json()` parses `{"token": {"$ne": null}}` into an object, and the driver passes it on as the operator "not null": the first user with a pending reset gets the attacker's password. On an endpoint that only checks a token, `{"$regex": "^a"}` lets them read it one character at a time instead.

## Fix
The `typeof` check runs when the request arrives, unlike a TypeScript `as string`, so only a real, non-empty string reaches `findOne`. With Mongoose, also set `mongoose.set("sanitizeFilter", true)` as a safety net.
