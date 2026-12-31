<!--
Tested with PHP 8.3.6 and Twig 3.32.1: the vulnerable version prints 49 and the output of id; the secure one prints both payloads as escaped text.
Sources:
  https://twig.symfony.com/doc/3.x/recipes.html (createTemplate)
  https://twig.symfony.com/doc/3.x/sandbox.html (templates are trusted code)
  https://twig.symfony.com/doc/3.x/filters/map.html
-->
# CWE-1336
applicability: native
context: Twig (order e-mail)

## Vulnerable
```php
use Twig\Environment;

function orderEmail(Environment $twig, string $name): string
{
>>>     $template = $twig->createTemplate("<p>Hi $name, your order has shipped.</p>");
>>>     return $template->render();
}
```

## Secure
```php
use Twig\Environment;

+++ const ORDER_EMAIL = '<p>Hi {{ name }}, your order has shipped.</p>';

function orderEmail(Environment $twig, string $name): string
{
+++     return $twig->createTemplate(ORDER_EMAIL)->render(['name' => $name]);
}
```

## Why
PHP puts the name into the string before Twig sees it, so the customer writes part of the template. The name `{{ 7 * 7 }}` comes back as `49`, and `{{ ['id']|map('system')|join }}` runs a shell command: Twig's `map` filter calls whatever PHP function it is given.

## Fix
The template is a constant, and the name is passed as a variable, so Twig never parses it as template code. Twig also escapes it for HTML. A real app would keep the template in a file such as `order_shipped.html.twig` and call `$twig->render()`. If customers really must write their own templates, render them only in Twig's sandbox, with a strict list of allowed tags, filters and functions. Twig's documentation says a template rendered without it has the same power as your application code.
