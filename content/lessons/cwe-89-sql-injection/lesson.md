# CWE-89
order: 2
name: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')
short: SQL Injection
category: Injection
playground: sqli

## Summary
User input is glued into an SQL string, so characters like `'` and `--` stop being data and start being SQL. Type `' OR '1'='1' --` as the user name in a login built this way and `WHERE name = '…' AND pw = '…'` becomes `WHERE name = '' OR '1'='1' --…`: always true, with the password check commented out.

## Impact
Reading or changing any data in the database, bypassing logins, and in some setups running commands on the database server. In 2023 the Cl0p gang used one SQL injection in the MOVEit Transfer file-sharing product (CVE-2023-34362) to steal data from over 2,000 organizations.

## Prevention
- Use parameterized queries / prepared statements for every value.
- Use an ORM's query builder correctly — raw-SQL escape hatches reintroduce the risk.
- Identifiers (table/column names, sort direction) can't be parameterized: map them through an allow-list.
- Run the application with a least-privilege database account.

## Quiz
Q: Why do prepared statements stop SQL injection?
- [ ] They escape quotes automatically
- [x] The query structure is sent separately from the values, so values can never become SQL syntax
- [ ] They check each value against the column's type
> It's not escaping: the database parses the statement with placeholders first, then binds the values as pure data. A value never passes through the SQL parser, so its quotes have nothing to break out of.

Q: A user picks a column to sort by (`?sort=price`). How do you make `ORDER BY` safe?
- [ ] Use a parameter placeholder for the column name
- [x] Check the value against a fixed allow-list of column names
- [ ] Remove spaces from the input
> Placeholders only work for values, not identifiers. Stripping spaces doesn't help either, because many databases accept comments like `/**/` in place of a space. An allow-list guarantees that only known column names reach the query.
