# CWE-636
applicability: native
context: Spring Security resource server + Spring Data Redis (list of cancelled tokens)

## Vulnerable
```java
@Component
class NotRevokedValidator implements OAuth2TokenValidator<Jwt> {
    private final StringRedisTemplate redis;
    NotRevokedValidator(StringRedisTemplate redis) { this.redis = redis; }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        return isRevoked(jwt.getId())
            ? OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"))
            : OAuth2TokenValidatorResult.success();
    }

    private boolean isRevoked(String tokenId) {
        try {
            return Boolean.TRUE.equals(redis.hasKey("revoked:" + tokenId));
        } catch (DataAccessException e) {
>>>             return false;
        }
    }
}
```

## Secure
```java
@Component
class NotRevokedValidator implements OAuth2TokenValidator<Jwt> {
    private final StringRedisTemplate redis;
    NotRevokedValidator(StringRedisTemplate redis) { this.redis = redis; }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        return isRevoked(jwt.getId())
            ? OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"))
            : OAuth2TokenValidatorResult.success();
    }

    private boolean isRevoked(String tokenId) {
        try {
            return Boolean.TRUE.equals(redis.hasKey("revoked:" + tokenId));
        } catch (DataAccessException e) {
+++             throw new JwtException("Could not check whether the token is revoked", e);
        }
    }
}
```

## Why
`return false` looks like the cautious choice, but the question is "is this token cancelled?", so `false` means "let them in". Someone's laptop is stolen and their token is cancelled. The thief keeps trying, and if Redis restarts or runs out of connections before the token expires, the token works again until Redis is back. Nothing is logged either.

## Fix
The method no longer gives an answer it doesn't have. Spring Security treats a `JwtException` from a validator as a failed authentication, so the request never reaches a controller. By default (since Spring Security 6) the client gets a `500`, not a `401`, which is honest: the server has a problem, the token may be fine. The price is that nobody can use the API while Redis is down, so set up automatic failover (Redis Sentinel or Cluster; a replica alone doesn't take over by itself). Make sure the list survives a restart as well: a Redis that comes back empty answers "not cancelled" for every token, and no exception warns you.
