# CWE-295
applicability: native
context: java.net.http.HttpClient

## Vulnerable
```java
static HttpClient billingClient() throws Exception {
    TrustManager[] trustAll = { new X509TrustManager() {
        public void checkClientTrusted(X509Certificate[] chain, String authType) {}
>>>         public void checkServerTrusted(X509Certificate[] chain, String authType) {}
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }};
    SSLContext ctx = SSLContext.getInstance("TLS");
>>>     ctx.init(null, trustAll, new SecureRandom());
    return HttpClient.newBuilder().sslContext(ctx).build();
}
```

## Secure
```java
static HttpClient billingClient() throws Exception {
    KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
    trust.load(null, null);
    try (InputStream in = Files.newInputStream(Path.of("/etc/ssl/certs/internal-ca.pem"))) {
        trust.setCertificateEntry("internal-ca",
            CertificateFactory.getInstance("X.509").generateCertificate(in));
    }
    TrustManagerFactory tmf =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
+++     tmf.init(trust);
    SSLContext ctx = SSLContext.getInstance("TLS");
+++     ctx.init(null, tmf.getTrustManagers(), null);
    return HttpClient.newBuilder().sslContext(ctx).build();
}
```

## Why
An empty `checkServerTrusted` never throws, so it doesn't matter who issued the certificate. `HttpClient` still compares the hostname, but that doesn't help: a man-in-the-middle writes the right name into a self-made certificate, and can then read or modify the traffic. This hand-written trust manager is one of the patterns the 2012 study *The Most Dangerous Code in the World* found in real SDKs.

## Fix
Build a `KeyStore` holding only the internal CA and let `TrustManagerFactory` create a real trust manager from it. `HttpClient` then validates the chain against that CA and checks the hostname by default. `java.net.http.HttpClient` has no `HostnameVerifier` hook; don't undo the name check with the JVM-wide `jdk.internal.httpclient.disableHostnameVerification` property (meant for tests), and with `HttpsURLConnection` never install a `HostnameVerifier` that returns `true`.
