# CWE-190
applicability: native
context: Flask + NumPy

## Vulnerable
```python
PRICES = np.array(load_price_list(), dtype=np.int32)  # cents, by product id

@app.post("/checkout")
def checkout():
    items = request.get_json()["items"]
    ids = np.array([i["product_id"] for i in items])
    qty = np.array([i["quantity"] for i in items], dtype=np.int32)
    if (qty <= 0).any():
        abort(400)
>>>     total = int((PRICES[ids] * qty).sum())
    charge(current_user, total)
    return {"total_cents": total}
```

## Secure
```python
PRICES = np.array(load_price_list(), dtype=np.int32)  # cents, by product id
MAX_QUANTITY = 1000

@app.post("/checkout")
def checkout():
    total = 0
    for item in request.get_json()["items"]:
        qty = item["quantity"]
+++         if type(qty) is not int or not 1 <= qty <= MAX_QUANTITY:
            abort(400)
+++         total += int(PRICES[item["product_id"]]) * qty  # Python ints don't wrap
    charge(current_user, total)
    return {"total_cents": total}
```

## Why
Python's own integers never overflow, but NumPy arrays have a fixed width. `int32` multiplication wraps silently, so a price of 49,999 cents times a quantity of 85,900 comes out as −53,196, and `charge` gets a negative amount.

## Fix
The quantity is checked to be a real integer within a business limit, and the arithmetic is done on plain Python `int`s (`int(...)` converts the NumPy price first), which grow as needed instead of wrapping. If you keep the vectorized form, use `int64` and still bound the inputs.
