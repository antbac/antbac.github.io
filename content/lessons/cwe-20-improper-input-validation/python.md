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
`int()` only checks that the text is a whole number, and `-5` is one. Add a $1,000 TV, then `quantity=-5` of $200 headphones, and the cart total is $0. The `KeyError` or `ValueError` from a missing or non-numeric field also becomes a 500 error instead of a clean 400.

## Fix
Validate type *and* business-rule ranges on the server. Libraries such as pydantic or marshmallow make these constraints declarative.
