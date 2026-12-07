# CWE-916
applicability: native
context: Express + argon2 (node-argon2)

## Vulnerable
```javascript
const crypto = require("node:crypto");

async function register(db, email, password) {
  const salt = crypto.randomBytes(16).toString("hex");
>>>   const hash = crypto.createHash("md5").update(salt + password).digest("hex");
  await db.query("INSERT INTO users (email, salt, pw_hash) VALUES ($1, $2, $3)", [email, salt, hash]);
}

async function checkLogin(db, email, password) {
  const { rows } = await db.query("SELECT salt, pw_hash FROM users WHERE email = $1", [email]);
  if (rows.length === 0) return false;
>>>   return crypto.createHash("md5").update(rows[0].salt + password).digest("hex") === rows[0].pw_hash;
}
```

## Secure
```javascript
const argon2 = require("argon2");

async function register(db, email, password) {
+++   const hash = await argon2.hash(password, { type: argon2.argon2id });
  await db.query("INSERT INTO users (email, pw_hash) VALUES ($1, $2)", [email, hash]);
}

async function checkLogin(db, email, password) {
  const { rows } = await db.query("SELECT pw_hash FROM users WHERE email = $1", [email]);
  if (rows.length === 0) return false;
+++   return argon2.verify(rows[0].pw_hash, password);
}
```

## Why
The random salt is a good start, but MD5 is one of the fastest hashes there is. Each guess costs the attacker a few nanoseconds, so a leaked table is cracked user by user at billions of guesses per second. The `===` comparison isn't constant-time either.

## Fix
`argon2.hash` produces an Argon2id string with its own random salt and memory-hard parameters, so the separate `salt` column is no longer needed. `argon2.verify` reads the parameters back from the string and compares safely.
