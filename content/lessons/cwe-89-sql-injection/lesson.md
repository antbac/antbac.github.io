<!--
  Sources:
  https://cwe.mitre.org/data/definitions/89.html
  https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
  https://xkcd.com/327/ (Exploits of a Mom, "Little Bobby Tables")
  Incident in Impact (MOVEit Transfer, CVE-2023-34362):
  https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a (CL0P, SQL injection zero-day, LEMURLOOT web shell named human2.aspx, exploitation from May 2023)
  https://cloud.google.com/blog/topics/threat-intelligence/zero-day-moveit-data-theft (Mandiant: human2.aspx masquerading as human.aspx)
  https://emsisoft.com/en/blog/44123/unpacking-the-moveit-breach-statistics-and-analysis/ (2,773 organizations, 95,788,491 individuals as of 28 June 2024)
-->
# CWE-89
order: 2
name: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')
short: SQL Injection
category: Injection
playground: sqli

## Summary
SQL injection happens when the app builds a query by gluing user input into the SQL text. The database then gets one long string and has no way to tell which parts the developer wrote and which parts the user typed. If the user types SQL, the database runs it.

Picture a form letter: "Please transfer ___ dollars to my savings account." It works fine until a customer fills in the blank with "100. Also, give the bearer of this letter the vault keys". The clerk reads the whole sheet as one instruction, and nothing on it shows where the template ends and the customer begins.

A walk-through: a login builds its query as `"SELECT * FROM users WHERE name = '" + name + "' AND pw = '" + pw + "'"`. The attacker types `admin' --` as the user name and anything as the password. The database receives `SELECT * FROM users WHERE name = 'admin' --' AND pw = 'x'`. The `'` closes the string early, and `--` starts a comment that swallows the password check. The attacker is now logged in as admin without knowing the password. Swap in `' OR '1'='1' --` and the query matches every row, so the app usually logs them in as whoever comes first in the table, which is often the admin.

The bug isn't the quote character. It's mixing code and data in one string. That's why the fix is to keep them apart, not to hunt for dangerous characters. [xkcd's Little Bobby Tables](https://xkcd.com/327/) is the classic illustration: a school whose student database met a boy named `Robert'); DROP TABLE Students;--`.

## Impact
Whatever the app's database account can do, the attacker can do: read every table (users, password hashes, orders, API keys), change data (make themselves admin, edit balances), delete it, and on some setups write files or run operating system commands on the database server. Hiding error messages doesn't save you. In *blind* SQL injection the attacker asks yes-or-no questions such as "is the first letter of the admin's hash greater than `m`?" and reads the answer from whether the page changes, or from how long it takes to load, one bit at a time. Tools like sqlmap automate this, so it's slow for the computer, not for the attacker.

A real incident: in May 2023 the **Cl0p** ransomware gang used an unknown SQL injection in **MOVEit Transfer**, a file-sharing product companies use to swap sensitive files (CVE-2023-34362). No login was needed. They used the injection to plant a web shell called `human2.aspx`, named to look like the product's real `human.aspx`, and used it to download the files stored on each server. They hit hundreds of servers before a patch existed. By June 2024 Emsisoft had counted 2,773 affected organizations and about 95.8 million people whose data was taken, including governments, banks, universities and airlines. One string concatenation, roughly 95 million records.

## Prevention
- Use parameterized queries (prepared statements) for every value: `WHERE name = ?` plus the value passed separately. The database parses the SQL first and only then plugs in the values, so a value can never become SQL, whatever characters it contains.
- Use your ORM or query builder normally, and watch its raw-SQL escape hatches (`FromSqlRaw`, `raw()`, `$queryRawUnsafe`, string-built JPQL): those bring the risk straight back.
- Table names, column names and `ASC`/`DESC` can't be parameters. Map the user's choice through a fixed allow-list, for example `{"price": "price", "date": "created_at"}`.
- Don't rely on escaping quotes, blocking keywords or a web application firewall. Numbers need no quotes (`1 OR 1=1`), and attackers have decades of tricks for getting past filters. These are extra layers at best.
- Give the app's database account only the rights it needs, so a successful injection can read less and can't drop tables or run commands.

## Quiz
Q: Why do prepared statements stop SQL injection?
- [ ] They escape every quote in the value automatically
- [ ] They check each value against the column's type and reject anything suspicious
- [x] The query's structure is sent separately from the values, so a value can never be parsed as SQL
- [ ] They run the query with a read-only database account
> The database parses `WHERE name = ?` first, and only then binds the value as plain data. The value never goes through the SQL parser, so its quotes have nothing to break out of. It isn't escaping: some drivers do emulate placeholders by escaping, but the point of the design is that values and code travel separately. A string column happily accepts `' OR '1'='1`, so type checks don't help, and prepared statements say nothing about account privileges.

Q: Users pick how to sort a product list (`?sort=price`). How do you make the `ORDER BY` part safe?
- [x] Check the value against a fixed allow-list of column names and use the matching entry
- [ ] Use a parameter placeholder for the column name, like any other value
- [ ] Remove spaces and quotes from the input
- [ ] Wrap the value in backticks or double quotes so it's treated as an identifier
> Placeholders work for values, not identifiers: `ORDER BY ?` sorts by a constant (or fails), not by the column you named. Stripping spaces doesn't help because many databases accept `/**/` in place of a space, and an attacker doesn't need quotes there at all. Quoting the identifier yourself is just string building again: a backtick or double quote in the input closes it. An allow-list means only names you wrote yourself can reach the query.

Q: An app escapes every `'` in user input and builds `"SELECT * FROM orders WHERE id = " + id`. What happens when the attacker sends `id=1 OR 1=1`?
- [ ] Nothing: with quotes escaped, there's no way to break out of the string
- [ ] The database rejects the query because `id` is a number column
- [ ] The escaping turns the input into the harmless string `'1 OR 1=1'`
- [x] The query returns every order, because a number in SQL isn't inside quotes, so there's nothing to break out of
> The value goes into a numeric context, so the attacker never needs a quote: `WHERE id = 1 OR 1=1` is valid SQL that matches every row. The database doesn't reject it, because the *query* is fine; it's just not the query you meant. Escaping can't wrap the input in quotes you didn't write. This is why "escape the dangerous characters" is fragile and placeholders are the fix: `WHERE id = ?` works the same for numbers and strings.

Q: A team's fix for an SQL injection report is to stop showing database error messages to users. Is the hole closed?
- [ ] Yes: without error messages, the attacker can't see the query results
- [x] No: the attacker can still ask yes-or-no questions and read the answers from the page's behaviour or its response time
- [ ] Yes, as long as the endpoint only returns `true` or `false`
- [ ] No, but adding rate limiting closes it
> That's *blind* SQL injection. The attacker injects conditions like `AND SUBSTRING(password,1,1) > 'm'` and watches whether the page changes, or uses a delay such as `SLEEP(5)` and times the response. A `true`/`false` endpoint is the perfect yes-or-no oracle. Rate limiting only slows it down, and tools like sqlmap are patient. Hiding errors is good hygiene, but the fix is a parameterized query.
