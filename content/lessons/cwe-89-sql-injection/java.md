# CWE-89
applicability: native
context: JDBC

## Vulnerable
```java
public Optional<User> findUser(Connection conn, String username) throws SQLException {
>>>     String sql = "SELECT id, email FROM users WHERE username = '" + username + "'";
>>>     try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery(sql)) {
        return rs.next() ? Optional.of(new User(rs.getLong("id"), rs.getString("email")))
                         : Optional.empty();
    }
}
```

## Secure
```java
public Optional<User> findUser(Connection conn, String username) throws SQLException {
+++     String sql = "SELECT id, email FROM users WHERE username = ?";
+++     try (PreparedStatement ps = conn.prepareStatement(sql)) {
+++         ps.setString(1, username);
        try (ResultSet rs = ps.executeQuery()) {
            return rs.next() ? Optional.of(new User(rs.getLong("id"), rs.getString("email")))
                             : Optional.empty();
        }
    }
}
```

## Why
`username = "' OR '1'='1' --"` turns the query into "every user". Concatenated JPQL/HQL strings (`em.createQuery("... '" + x + "'")`) have the same problem.

## Fix
`PreparedStatement` sends the SQL and the values separately. With JPA, use named parameters (`:username`) or Spring Data derived queries.
