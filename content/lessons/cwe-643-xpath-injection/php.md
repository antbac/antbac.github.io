<!--
Tested with PHP 8.3.6: both payloads return another customer's order in the vulnerable version and null in the secure one. DOMXPath::quote() tried on PHP 8.4.25 and 8.5.10, including a value with both kinds of quotes.
Sources:
  https://www.php.net/manual/en/simplexmlelement.xpath.php
  https://www.php.net/manual/en/domxpath.quote.php (8.4)
-->
# CWE-643
applicability: native
context: SimpleXML

## Vulnerable
```php
function findOrder(SimpleXMLElement $orders, string $id, string $email): ?SimpleXMLElement
{
>>>     $found = $orders->xpath("/orders/order[@id='$id' and email='$email']");
    return $found[0] ?? null;
}
```

## Secure
```php
function findOrder(SimpleXMLElement $orders, string $id, string $email): ?SimpleXMLElement
{
+++     foreach ($orders->order as $order) {
+++         if ((string) $order['id'] === $id && (string) $order->email === $email) {
+++             return $order;
+++         }
+++     }
    return null;
}
```

## Why
Both values land inside the quotes of the expression. The e-mail `x' or '1'='1` closes the quote and makes the condition true for every order, so the page shows the first customer's name and address. With `x' or @id='1002` the attacker picks the order. `addslashes` doesn't help, because a backslash means nothing in XPath: the quote still ends the text.

## Fix
PHP's XPath functions have no variables to bind values to, so the input stays out of the expression: PHP walks through the orders and compares plain strings. The casts to `string` are needed, because `$order['id']` is an object and `===` would never match. If you do need XPath, PHP 8.4 added `DOMXPath::quote()`, which returns the value as a correctly quoted XPath string. Leave out your own quotes around it: `"//order[@id=" . DOMXPath::quote($id) . "]"`.
