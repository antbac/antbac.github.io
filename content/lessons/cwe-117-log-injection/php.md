<!--
Tested with PHP 8.3.6 writing to an error_log file: the vulnerable version writes the forged second line; the secure one writes one line with \n, \u001b and \u2028 escaped. Monolog 3.14.0's JsonFormatter escapes them too.
Sources:
  https://www.php.net/manual/en/function.error-log.php
  https://www.php.net/manual/en/function.json-encode.php
  https://www.php.net/manual/en/json.constants.php
  https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
-->
# CWE-117
applicability: native
context: error_log()

## Vulnerable
```php
$username = $_POST['username'] ?? '';
$password = $_POST['password'] ?? '';

if (!checkPassword($username, $password)) {
>>>     error_log("login failed user=$username ip={$_SERVER['REMOTE_ADDR']}");
    http_response_code(401);
    exit('Wrong username or password');
}
```

## Secure
```php
$username = $_POST['username'] ?? '';
$password = $_POST['password'] ?? '';

if (!checkPassword($username, $password)) {
+++     $user = json_encode(mb_substr($username, 0, 64), JSON_INVALID_UTF8_SUBSTITUTE);
+++     error_log("login failed ip={$_SERVER['REMOTE_ADDR']} user=$user");
    http_response_code(401);
    exit('Wrong username or password');
}
```

## Why
When PHP logs to a file, `error_log` writes the message as it is, line breaks included. A username with a line break followed by `[15-Dec-2026 02:13:07 UTC] login ok user=admin ip=10.0.0.5` adds a line that looks exactly like one PHP wrote itself: a successful admin login that never happened.

## Fix
`json_encode` puts the value in quotes and writes line breaks, quotes, the ESC byte and all non-ASCII characters as escapes such as `\n` and `\u001b`, so it always stays one value on one line. `JSON_INVALID_UTF8_SUBSTITUTE` covers bytes that aren't valid UTF-8, for which `json_encode` otherwise returns `false`, and then the username would be missing from the log. The IP address comes first, where the value can't push it around. With Monolog, put user data in the context array and use the `JsonFormatter`, which does this for every field.
