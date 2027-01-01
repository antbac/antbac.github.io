# CWE-494
applicability: native
context: CMS that installs plugin updates, ZipArchive + sodium

## Vulnerable
```php
function updatePlugin(string $slug, string $version): void
{
    $url = "https://plugins.example.com/$slug/$version.zip";
    $file = tempnam(sys_get_temp_dir(), 'plugin');
>>>     file_put_contents($file, file_get_contents($url));

    $zip = new ZipArchive();
    if ($zip->open($file) !== true) {
        throw new RuntimeException('Not a ZIP file');
    }
    $zip->extractTo(PLUGIN_DIR . "/$slug");
    $zip->close();
}
```

## Secure
```php
function updatePlugin(string $slug, string $version): void
{
    $url = "https://plugins.example.com/$slug/$version.zip";
+++     $data = file_get_contents($url);
+++     $signature = file_get_contents("$url.sig");
+++     if ($data === false || $signature === false || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
+++         throw new RuntimeException('Download failed');
+++     }
+++     $signed = "$slug\n$version\n" . hash('sha256', $data);
+++     if (!sodium_crypto_sign_verify_detached($signature, $signed, RELEASE_PUBLIC_KEY)) {
+++         throw new RuntimeException('Update is not signed by us');
+++     }
    $file = tempnam(sys_get_temp_dir(), 'plugin');
    file_put_contents($file, $data);

    $zip = new ZipArchive();
    if ($zip->open($file) !== true) {
        throw new RuntimeException('Not a ZIP file');
    }
    $zip->extractTo(PLUGIN_DIR . "/$slug");
    $zip->close();
}
```

## Why
A plugin is PHP code that runs on every site that installs it. This function unpacks whatever the plugin server sends; "is it a ZIP file?" is the only question it asks. One break-in at the plugin server, and every site that updates runs the attacker's code.

## Fix
The publisher signs a short text with the plugin's name, its version and the hash of the ZIP, and the site checks it with the public key it already has. Including the name and version matters: with a signature on the ZIP alone, a hijacked server could answer with a *different* genuinely signed file, such as an old version with a known hole. The private key belongs on a separate machine, not on the plugin server. This works only if the site itself decides what to ask for. Take `$slug` from the site's own list of installed plugins, and before calling this function, refuse any `$version` that isn't newer than the installed one. If the plugin server alone decides which version is "the latest", a hijacked server can simply announce the old one, and its signature fits.
