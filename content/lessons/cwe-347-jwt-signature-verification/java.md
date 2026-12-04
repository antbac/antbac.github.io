# CWE-347
applicability: native
context: Spring Security + Nimbus JOSE+JWT

## Vulnerable
```java
public class JwtAuthenticator {

    public Authentication authenticate(String token) throws Exception {
        SignedJWT jwt = SignedJWT.parse(token);
>>>         JWK jwk = jwt.getHeader().getJWK();          // public key sent along with the token
>>>         if (jwk == null || !jwt.verify(new RSASSAVerifier(jwk.toRSAKey()))) {
            throw new BadCredentialsException("Invalid token");
        }
        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        return new UsernamePasswordAuthenticationToken(
            claims.getSubject(), null, roles(claims));
    }
}
```

## Secure
```java
public class JwtAuthenticator {
    private static final String ISSUER = "https://login.example.com/";
    private final ConfigurableJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();

    public JwtAuthenticator() throws MalformedURLException {
+++         JWKSource<SecurityContext> keys = JWKSourceBuilder
+++             .create(new URL(ISSUER + ".well-known/jwks.json")).build();
+++         processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keys));
        processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
            "orders-api",
            new JWTClaimsSet.Builder().issuer(ISSUER).build(),
            Set.of("sub", "exp")));
    }

    public Authentication authenticate(String token) throws Exception {
        JWTClaimsSet claims = processor.process(token, null); // alg, key, signature, iss, aud, exp
        return new UsernamePasswordAuthenticationToken(
            claims.getSubject(), null, roles(claims));
    }
}
```

## Why
The signature is checked, but against the public key embedded in the token's own `jwk` header. The attacker generates their own RSA key pair, signs `{"sub": "admin"}` with the private key, and puts the public half in the header. The check passes because the token is consistent with itself, which proves nothing about who issued it. Expiry, issuer and audience are never checked either.

## Fix
Keys come only from the identity provider's JWKS URL (looked up by `kid` and cached), and the key selector accepts only `RS256`, so `none`, `HS256` and embedded keys are all rejected. The claims verifier enforces audience, issuer and expiry. In Spring Boot, setting `spring.security.oauth2.resourceserver.jwt.issuer-uri` configures the key source, RS256-only verification and the issuer and expiry checks for you; the audience is only checked if you also set `spring.security.oauth2.resourceserver.jwt.audiences`.
