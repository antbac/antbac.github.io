# CWE-494
applicability: native
context: server that downloads plugins at startup (java.net.http, URLClassLoader)

## Vulnerable
```java
record PluginRef(String className, URI uri) {}

Plugin load(PluginRef ref) throws Exception {
>>>     var loader = new URLClassLoader(new URL[] { ref.uri().toURL() });
    return (Plugin) loader.loadClass(ref.className())
            .getDeclaredConstructor().newInstance();
}
```

## Secure
```java
+++ record PluginRef(String className, URI uri, String sha256) {}   // from plugins.yml in our repository

Plugin load(PluginRef ref) throws Exception {
+++     byte[] jar = http.send(HttpRequest.newBuilder(ref.uri()).build(),
+++             HttpResponse.BodyHandlers.ofByteArray()).body();
+++     byte[] actual = MessageDigest.getInstance("SHA-256").digest(jar);
+++     if (!HexFormat.of().formatHex(actual).equals(ref.sha256())) {
+++         throw new SecurityException("Unexpected content: " + ref.uri());
+++     }
+++     Path file = Files.createTempFile("plugin", ".jar");   // readable and writable by us only
+++     Files.write(file, jar);
+++     var loader = new URLClassLoader(new URL[] { file.toUri().toURL() });
    return (Plugin) loader.loadClass(ref.className())
            .getDeclaredConstructor().newInstance();
}
```

## Why
`URLClassLoader` accepts a web address, downloads the JAR and runs the classes in it, all in one step. There is no moment at which anybody looks at what arrived. If the plugin server is taken over, the next restart runs the attacker's code with all the rights of this server, including its database password.

## Fix
The expected hash is stored with the plugin list in your own repository, so it changes only through a reviewed commit and not when the plugin server changes. The bytes are downloaded once, checked, and the *same* bytes are loaded. Checking the address first and then letting `URLClassLoader` download it again would be a mistake: the server could send a clean file the first time and another one the second time.
