<!--
Tested with PHP 8.3.6 and SQLite: the payload returns the admin row from the vulnerable version and false from the secure one.
Sources:
  https://www.php.net/manual/en/pdo.prepare.php (markers stand for data literals only)
  https://www.php.net/manual/en/ref.pdo-mysql.php (emulated prepares by default)
  https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html
-->
# CWE-89
applicability: native
context: PDO

## Vulnerable
```php
function findUser(PDO $db, string $username): array|false
{
>>>     $sql = "SELECT id, email FROM users WHERE username = '$username'";
>>>     return $db->query($sql)->fetch(PDO::FETCH_ASSOC);
}
```

## Secure
```php
function findUser(PDO $db, string $username): array|false
{
+++     $stmt = $db->prepare('SELECT id, email FROM users WHERE username = ?');
+++     $stmt->execute([$username]);
    return $stmt->fetch(PDO::FETCH_ASSOC);
}
```

## Why
PHP fills in variables inside double quotes, so `$username` becomes part of the SQL text before the database sees it. The username `' OR '1'='1' -- ` closes the string and makes the condition true for every row, and `fetch` returns the first user, often the admin.

## Fix
`prepare` gets a constant string and `execute` passes the value separately, so a quote in it is just a quote. Calling `prepare` on a string that already contains `$username` protects nothing. With MySQL, PDO fills in the values itself by default; set `PDO::ATTR_EMULATE_PREPARES` to `false` to have the server do it. Placeholders only work for values, so choose table names, column names and `ASC`/`DESC` from a fixed list. The same goes for Laravel's `DB::raw` and `whereRaw`: pass user input as bindings, never inside the string.
