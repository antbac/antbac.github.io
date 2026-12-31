<!--
Tested with PHP 8.3.6: system("id") and ('sys'.'tem')('id') run in the vulnerable version; the secure one computes 2 * (3 + 4), 10-4-3, 8/4/2 and -(1+2)*3 correctly and throws on both payloads and on malformed input. ExpressionLanguage 7.4.28 returns a constant's value for constant("DB_PASSWORD").
Sources:
  https://www.php.net/manual/en/function.eval.php
  https://www.php.net/manual/en/functions.variable-functions.php
  https://symfony.com/doc/current/components/expression_language.html
-->
# CWE-94
applicability: native
context: Plain PHP

## Vulnerable
```php
function calc(string $expression): float
{
>>>     return eval("return $expression;");
}
```

## Secure
```php
+++ final class Calculator
{
    private array $tokens;

    public function calc(string $expression): float
    {
        if (strlen($expression) > 200) {
            throw new InvalidArgumentException('Expression too long');
        }
+++         preg_match_all('/\d+(?:\.\d+)?|\S/', $expression, $matches);
        $this->tokens = $matches[0];
        $value = $this->sum();
+++         return $this->tokens === [] ? $value : throw new InvalidArgumentException('Unexpected input');
    }

    private function sum(): float
    {
        $value = $this->product();
        while (in_array($this->tokens[0] ?? '', ['+', '-'], true)) {
            $value += array_shift($this->tokens) === '+' ? $this->product() : -$this->product();
        }
        return $value;
    }

    private function product(): float
    {
        $value = $this->factor();
        while (in_array($this->tokens[0] ?? '', ['*', '/'], true)) {
            $value = array_shift($this->tokens) === '*' ? $value * $this->factor() : $value / $this->factor();
        }
        return $value;
    }

    private function factor(): float
    {
        $token = array_shift($this->tokens) ?? '';
        if ($token === '-') {
            return -$this->factor();
        }
        if ($token === '(') {
            $value = $this->sum();
            return array_shift($this->tokens) === ')' ? $value : throw new InvalidArgumentException('Missing )');
        }
+++         return is_numeric($token) ? (float) $token : throw new InvalidArgumentException('Unexpected input');
    }
}
```

## Why
`eval` runs any PHP. The "expression" `system('id')` executes a command on the server, and `file_put_contents('shell.php', '<?php system($_GET[0]);')` leaves a back door behind. Removing words such as `system` doesn't help, because PHP also calls functions by name from a string: `('sys'.'tem')('id')` does the same.

## Fix
The input is split into numbers and single characters, and the class only knows numbers, parentheses and four operators. Letters, quotes and `$` have no meaning here, so they end in an exception. If you need richer formulas, use a library with its own small language, such as Symfony's ExpressionLanguage, and check which functions it offers: by default its `constant()` can read your application's constants. The same rule covers PHP's quieter forms of `eval`: never let input choose a function name (`$name()`, `call_user_func`) or a file for `include`.
