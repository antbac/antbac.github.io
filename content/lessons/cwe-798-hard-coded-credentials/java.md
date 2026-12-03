# CWE-798
applicability: native
context: Spring Boot, JDBC

## Vulnerable
```java
@Configuration
public class DataSourceConfig {

    @Bean
    public DataSource dataSource() {
        HikariDataSource ds = new HikariDataSource();
        ds.setJdbcUrl("jdbc:postgresql://db.internal.example:5432/orders");
        ds.setUsername("orders_app");
>>>         ds.setPassword("Sup3rS3cret!");
        return ds;
    }
}
```

## Secure
```java
@Configuration
public class DataSourceConfig {

    @Bean
    public DataSource dataSource(
            @Value("${db.url}") String url,
            @Value("${db.username}") String username,
+++             @Value("${db.password}") String password) { // resolved from env / Vault at startup
        HikariDataSource ds = new HikariDataSource();
        ds.setJdbcUrl(url);
        ds.setUsername(username);
+++         ds.setPassword(password);
        return ds;
    }
}
```

## Why
The password is a string constant, so it ends up in Git history and in the compiled `.class` file inside the JAR. Anyone with the JAR can recover it with `javap -c` or simply `strings`, and changing the password means rebuilding and redeploying.

## Fix
Spring resolves `${db.password}` at startup from environment variables (`DB_PASSWORD`) or a secret backend such as Spring Cloud Vault or AWS Secrets Manager. If the property is missing, startup fails. Even better, use short-lived database credentials (Vault's database engine or cloud IAM database auth) so there is no long-lived password at all.
