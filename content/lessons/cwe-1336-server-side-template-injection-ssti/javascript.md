# CWE-1336
applicability: native
context: Express + EJS order confirmation

## Vulnerable
```javascript
const ejs = require("ejs");

app.get("/order/:id/confirmation", requireLogin, async (req, res) => {
  const order = await Orders.findForUser(req.params.id, req.user.id);
  const note = req.query.note ?? "Thanks for your order!";
>>>   const html = ejs.render(
>>>     `<h1>Order <%= order.number %></h1><p>${note}</p>`,
    { order }
  );
  res.send(html);
});
```

## Secure
```javascript
const ejs = require("ejs");

+++ const CONFIRMATION = ejs.compile(
+++   "<h1>Order <%= order.number %></h1><p><%= note %></p>"
+++ );

app.get("/order/:id/confirmation", requireLogin, async (req, res) => {
  const order = await Orders.findForUser(req.params.id, req.user.id);
  const note = String(req.query.note ?? "Thanks for your order!");
+++   res.send(CONFIRMATION({ order, note }));
});
```

## Why
The JavaScript template literal inserts `note` into the EJS source, and EJS compiles that source into a function. `?note=<%= global.process.mainModule.require('child_process').execSync('id') %>` runs a command on the server.

## Fix
The EJS template is fixed and compiled once at start-up. `note` is passed as data and printed with `<%= %>`, which HTML-escapes it, so EJS never treats it as code. Mixing `${}` template literals with a template engine is the trap to look for.
