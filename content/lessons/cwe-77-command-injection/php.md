<!--
Tested with PHP 8.3.6 with sendmail_path set to a script that prints its arguments (no real Sendmail): the payload arrives as separate -OQueueDirectory and -X arguments; the secure version always passes only -fnoreply@shop.example. The address "a\"\ -X/tmp/x.php\ \"b"@x.example passes FILTER_VALIDATE_EMAIL and still splits into a -X argument in "-f$from".
Sources:
  https://www.php.net/manual/en/function.mail.php (additional_params, escapeshellcmd)
  https://nvd.nist.gov/vuln/detail/CVE-2016-10033
  https://nvd.nist.gov/vuln/detail/CVE-2016-10045 (bypass of the first PHPMailer fix)
-->
# CWE-77
applicability: native
context: mail() and sendmail (argument injection)

## Vulnerable
```php
$from = $_POST['email'] ?? '';
$message = $_POST['message'] ?? '';

mail(
    'support@shop.example',
    'Contact form',
    $message,
    ['From' => 'noreply@shop.example'],
>>>     "-f$from",
);
```

## Secure
```php
$from = $_POST['email'] ?? '';
$message = $_POST['message'] ?? '';

+++ if (!filter_var($from, FILTER_VALIDATE_EMAIL)) {
+++     http_response_code(400);
+++     exit('Invalid email address');
+++ }

mail(
    'support@shop.example',
    'Contact form',
    $message,
+++     ['From' => 'noreply@shop.example', 'Reply-To' => $from],
+++     '-fnoreply@shop.example',
);
```

## Why
The fifth argument of `mail()` is added to the command line of the `sendmail` program. PHP runs it through `escapeshellcmd`, so `;` and `|` are harmless, but a space still starts a new argument. The "address" `x@evil.example -OQueueDirectory=/tmp -X/var/www/html/log.php` tells Sendmail to write its log to a `.php` file in the web root. The log contains the message, so if the message holds PHP code, the attacker only has to open `/log.php` to run it. PHPMailer had this hole in 2016 (CVE-2016-10033).

## Fix
Nothing from the user reaches the command line any more: the envelope sender is a constant, and the visitor's address goes in `Reply-To`, where staff need it. The `filter_var` check keeps line breaks, and with them extra headers, out of that field. The check alone would not make `"-f$from"` safe, because it accepts some addresses with quotes and backslashes that the shell splits into several arguments. A mailer library that speaks SMTP avoids the command line altogether.
