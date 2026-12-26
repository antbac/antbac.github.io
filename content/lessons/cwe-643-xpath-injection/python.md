# CWE-643
applicability: native
context: Flask + lxml

## Vulnerable
```python
ORDERS = etree.parse("orders.xml")

@app.get("/track")
def track_order():
    order_id = request.args.get("order", "")
    email = request.args.get("email", "")
>>>     found = ORDERS.xpath(f"/orders/order[@id='{order_id}' and email='{email}']")
    if not found:
        abort(404)
    order = found[0]
    return {"status": order.findtext("status"), "shipTo": order.findtext("shipTo")}
```

## Secure
```python
ORDERS = etree.parse("orders.xml")

@app.get("/track")
def track_order():
    order_id = request.args.get("order", "")
    email = request.args.get("email", "")
+++     found = ORDERS.xpath("/orders/order[@id=$id and email=$email]",
+++                          id=order_id, email=email)
+++     if len(found) != 1:
        abort(404)
    order = found[0]
    return {"status": order.findtext("status"), "shipTo": order.findtext("shipTo")}
```

## Why
The f-string puts both query parameters inside the expression's quotes, so `email=x' or '1'='1` closes the literal and makes the predicate true for every order: the guest sees the first customer's status and delivery address. `x' or @id='1002` picks any order they like, no e-mail needed.

## Fix
lxml binds keyword arguments to the `$id` and `$email` variables in the expression. The expression text never changes, and the values are compared as strings whatever quotes they contain. Requiring exactly one match is a second line of defence if a query ever does go wrong.
