<!--
Tested with PHP 8.3.6 against OpenLDAP slapd: adm* and jsmith)(telephoneNumber=0* find an entry in the vulnerable version and nothing in the secure one; jsmith is found by both. LDAP_ESCAPE_DN leaves *, ( and ) unescaped.
Sources:
  https://www.php.net/manual/en/function.ldap-escape.php
  https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html
-->
# CWE-90
applicability: native
context: ext-ldap (login looks up the user's entry, then binds as it)

## Vulnerable
```php
function findUserDn(LDAP\Connection $ldap, string $username): ?string
{
    $result = ldap_search(
        $ldap,
        'ou=people,dc=example,dc=com',
>>>         "(&(objectClass=person)(uid=$username))",
        ['uid'],
    );
    if ($result === false || ldap_count_entries($ldap, $result) !== 1) {
        return null;
    }
    return ldap_get_dn($ldap, ldap_first_entry($ldap, $result));
}
```

## Secure
```php
function findUserDn(LDAP\Connection $ldap, string $username): ?string
{
+++     $uid = ldap_escape($username, '', LDAP_ESCAPE_FILTER);
    $result = ldap_search(
        $ldap,
        'ou=people,dc=example,dc=com',
+++         "(&(objectClass=person)(uid=$uid))",
        ['uid'],
    );
    if ($result === false || ldap_count_entries($ldap, $result) !== 1) {
        return null;
    }
    return ldap_get_dn($ldap, ldap_first_entry($ldap, $result));
}
```

## Why
The username becomes part of the filter, so `*`, `(` and `)` in it are syntax. `adm*` finds the admin's entry without the full name, and `jsmith)(telephoneNumber=0*` asks whether jsmith's phone number starts with 0. If the login page answers differently when an entry was found, the attacker can read the directory one character at a time.

## Fix
`ldap_escape` with `LDAP_ESCAPE_FILTER` turns `*`, `(`, `)`, `\` and NUL into `\2a`, `\28`, `\29`, `\5c` and `\00`, so the directory looks for a uid that really contains those characters. Use `LDAP_ESCAPE_DN` instead when the value goes into a DN: the two contexts have different special characters, and one flag doesn't cover the other. `addslashes` and `htmlspecialchars` know nothing about LDAP and leave `*` and the parentheses alone.
