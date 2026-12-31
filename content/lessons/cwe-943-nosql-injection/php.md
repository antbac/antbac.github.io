<!--
Tested with PHP 8.3.6, mongodb extension 1.15.0 and library 1.15.0, against a stand-in server that runs the received filters in mongomock (no real MongoDB): token[$ne]=x and a missing token both change a password in the vulnerable version; the secure one answers 400, and still accepts a valid token.
Sources:
  https://www.php.net/manual/en/mongodb.security.request_injection.php
  https://www.mongodb.com/docs/manual/reference/operator/query/ne/ (also matches documents without the field)
-->
# CWE-943
applicability: native
context: MongoDB PHP library

## Vulnerable
```php
function resetPassword(MongoDB\Collection $users): void
{
>>>     $user = $users->findOne(['reset_token' => $_POST['token'] ?? null]);
    if ($user === null) {
        http_response_code(400);
        exit('Invalid or expired token');
    }
    $users->updateOne(['_id' => $user['_id']], [
        '$set' => ['password_hash' => password_hash($_POST['password'], PASSWORD_DEFAULT)],
        '$unset' => ['reset_token' => ''],
    ]);
}
```

## Secure
```php
function resetPassword(MongoDB\Collection $users): void
{
+++     $token = $_POST['token'] ?? null;
+++     $password = $_POST['password'] ?? null;
+++     if (!is_string($token) || $token === '' || !is_string($password) || $password === '') {
+++         http_response_code(400);
+++         exit('Bad request');
+++     }
    $user = $users->findOne(['reset_token' => $token]);
    if ($user === null) {
        http_response_code(400);
        exit('Invalid or expired token');
    }
    $users->updateOne(['_id' => $user['_id']], [
        '$set' => ['password_hash' => password_hash($password, PASSWORD_DEFAULT)],
        '$unset' => ['reset_token' => ''],
    ]);
}
```

## Why
PHP turns form fields with square brackets into arrays, no JSON needed. Posting `token[$ne]=x&password=hunter2` makes `$_POST['token']` the array `['$ne' => 'x']`, and MongoDB reads that as "not equal to x". The query matches the first user whose token is anything else, or who has none, and that user gets the attacker's password. Leaving `token` out is no better: `null` matches users who have no token at all.

## Fix
Only a non-empty string gets near the query, so the filter can only mean "equals". PHP's manual suggests casting with `(string)`, which also stops the attack, but turns an array into the text `Array` with a warning; rejecting the request is clearer. In Laravel, the validation rule `string` does this check, and in a function of your own a `string $token` parameter refuses an array with a `TypeError`.
