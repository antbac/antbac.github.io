# CWE-20
applicability: native
context: Flask

## Vulnerable
```python
@app.post("/cart/add")
@login_required
def add_to_cart():
    product = db.get_or_404(Product, request.form["product_id"])
>>>     qty = int(request.form["quantity"])
    cart.add(product, qty, total=product.price * qty)
    return redirect("/cart")
```

## Secure
```python
@app.post("/cart/add")
@login_required
def add_to_cart():
    product = db.get_or_404(Product, request.form["product_id"])
    try:
        qty = int(request.form["quantity"])
    except (KeyError, ValueError):
        abort(400)
+++     if not 1 <= qty <= 100:
+++         abort(400)
    cart.add(product, qty, total=product.price * qty)
    return redirect("/cart")
```

## Why
`quantity=-5` passes `int()` and produces a negative total, which can credit the attacker's account or cancel out other items.

## Fix
Validate type *and* business-rule ranges on the server. Libraries such as pydantic or marshmallow make these constraints declarative.
