# CWE-1336
applicability: native
context: Spring service + FreeMarker welcome e-mail

## Vulnerable
```java
public String welcomeEmail(User user) throws Exception {
    Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
>>>     String source = "Hi " + user.getDisplayName() + ",\nwelcome to ${shop}!";
>>>     Template t = new Template("welcome", new StringReader(source), cfg);
    StringWriter out = new StringWriter();
    t.process(Map.of("shop", "Acme"), out);
    return out.toString();
}
```

## Secure
```java
private final Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);

@PostConstruct
void init() {
    cfg.setClassForTemplateLoading(getClass(), "/templates");
+++     cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
    cfg.setAPIBuiltinEnabled(false);
}

public String welcomeEmail(User user) throws Exception {
+++     Template t = cfg.getTemplate("welcome.ftl"); // "Hi ${name},\nwelcome to ${shop}!"
    StringWriter out = new StringWriter();
+++     t.process(Map.of("name", user.getDisplayName(), "shop", "Acme"), out);
    return out.toString();
}
```

## Why
The display name, which the user chooses, becomes FreeMarker source. A name of `${"freemarker.template.utility.Execute"?new()("id")}` runs `id` on the server when the e-mail is generated, the same technique used against VMware Workspace ONE (CVE-2022-22954).

## Fix
The template comes from the application's resources and the name is passed in the data model, so it is printed, never parsed. Blocking `?new` from creating classes and keeping `?api` off limits the damage if any template is ever built from untrusted text.
