# CWE-346
applicability: native
context: small database browser for local development (PDO)

## Vulnerable
```php
<?php
// For local development only, so no login
$site = $_SERVER['HTTP_SEC_FETCH_SITE'] ?? 'none';
>>> if ($_SERVER['REMOTE_ADDR'] !== '127.0.0.1' || $site === 'cross-site') {
    http_response_code(403);
    exit('Local use only');
}

$db = new PDO('sqlite:' . DB_FILE);
$rows = $db->query('SELECT * FROM customers LIMIT 100');

header('Content-Type: application/json');
echo json_encode($rows->fetchAll(PDO::FETCH_ASSOC));
```

## Secure
```php
<?php
// For local development only, so no login
+++ const HOSTS = ['localhost:8080', '127.0.0.1:8080'];
$site = $_SERVER['HTTP_SEC_FETCH_SITE'] ?? 'none';
+++ $host = $_SERVER['HTTP_HOST'] ?? '';
+++ if ($_SERVER['REMOTE_ADDR'] !== '127.0.0.1' || $site === 'cross-site' || !in_array($host, HOSTS, true)) {
    http_response_code(403);
    exit('Local use only');
}

$db = new PDO('sqlite:' . DB_FILE);
$rows = $db->query('SELECT * FROM customers LIMIT 100');

header('Content-Type: application/json');
echo json_encode($rows->fetchAll(PDO::FETCH_ASSOC));
```

## Why
Two checks, and a rebound page passes both. `REMOTE_ADDR` is `127.0.0.1`, because the request comes from the developer's own browser. And `Sec-Fetch-Site` doesn't say `cross-site`: the browser thinks the page at `http://evil.example:8080` is talking to itself, and over plain HTTP to such a name it doesn't send this header at all. So the page can read the customer table.

## Fix
The name in `Host` must be one of the two that a developer would really type. `in_array` with `true` compares exactly. Use `HTTP_HOST`, which is what the browser sent, not `SERVER_NAME`, whose meaning depends on how the web server is configured. And keep real customer data out of development databases: then a mistake like this one costs much less.
