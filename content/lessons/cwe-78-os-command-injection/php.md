<!--
Tested with PHP 8.3.6 (built-in server, stub ping that prints its arguments): "8.8.8.8; id" runs id in the vulnerable version; the secure one answers 400 to it, to a trailing line break, to a leading "-" and to host[]=a.
Sources:
  https://www.php.net/manual/en/function.proc-open.php (array command since 7.4, no shell)
  https://www.php.net/manual/en/function.escapeshellcmd.php
  https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html (PHP section)
-->
# CWE-78
applicability: native
context: Plain PHP

## Vulnerable
```php
$host = $_GET['host'] ?? '';

header('Content-Type: text/plain');
>>> echo shell_exec("ping -c 1 $host");
```

## Secure
```php
$host = $_GET['host'] ?? '';
+++ if (!is_string($host) || !preg_match('/\A[a-z0-9][a-z0-9.-]{0,252}\z/i', $host)) {
+++     http_response_code(400);
+++     exit('Invalid host');
+++ }

header('Content-Type: text/plain');
+++ $process = proc_open(['ping', '-c', '1', '-w', '5', '--', $host], [1 => ['pipe', 'w']], $pipes);
echo stream_get_contents($pipes[1]);
fclose($pipes[1]);
proc_close($process);
```

## Why
`shell_exec` hands the whole string to a shell, so `host=8.8.8.8; cat /etc/passwd` runs two commands and prints the result of both. `exec`, `system`, `passthru`, `popen` and PHP's backtick operator all go through a shell in the same way.

## Fix
Since PHP 7.4, `proc_open` accepts the command as an array and starts the program directly, without a shell, so `; cat /etc/passwd` would only be part of a strange hostname. The pattern rejects it anyway, along with a leading `-` that `ping` would read as an option. It ends in `\z` rather than `$`, because `$` also matches just before a trailing line break. Symfony's `Process` class takes the same kind of array. If you're stuck with `exec`, wrap each argument in `escapeshellarg`, not the whole command in `escapeshellcmd`, which still lets the attacker add options.
