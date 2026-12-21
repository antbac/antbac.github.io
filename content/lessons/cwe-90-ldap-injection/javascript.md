# CWE-90
applicability: native
context: Node.js + ldapts

## Vulnerable
```javascript
async function findUserDn(client, username) {
  const { searchEntries } = await client.search("ou=people,dc=example,dc=com", {
    scope: "sub",
>>>     filter: `(&(objectClass=person)(uid=${username}))`,
    attributes: ["dn"],
    sizeLimit: 2,
  });
  return searchEntries.length === 1 ? searchEntries[0].dn : null;
}
```

## Secure
```javascript
import { AndFilter, EqualityFilter } from "ldapts";

async function findUserDn(client, username) {
  const { searchEntries } = await client.search("ou=people,dc=example,dc=com", {
    scope: "sub",
+++     filter: new AndFilter({
+++       filters: [
+++         new EqualityFilter({ attribute: "objectClass", value: "person" }),
+++         new EqualityFilter({ attribute: "uid", value: username }),
+++       ],
+++     }),
    attributes: ["dn"],
    sizeLimit: 2,
  });
  return searchEntries.length === 1 ? searchEntries[0].dn : null;
}
```

## Why
A template literal is string concatenation: a username of `adm*` becomes a wildcard search and `jsmith)(mail=a*` adds a condition of the attacker's choosing. Each answer the login gives ("unknown user" or "wrong password") then tells the attacker whether their guess matched.

## Fix
Filter objects keep the structure in code and the username as a value. `EqualityFilter` always means "uid equals exactly this": ldapts sends the value as its own field of the binary (BER) filter, never parsed as filter text, so `*` and parentheses are searched for literally and can't add conditions or wildcards.
