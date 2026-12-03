# CWE-77
applicability: native
context: ProcessBuilder (argument injection)

## Vulnerable
```java
@PostMapping("/import")
public void importRepo(@RequestBody ImportRequest req) throws Exception {
    Path dest = Files.createTempDirectory("import");
>>>     new ProcessBuilder("git", "clone", req.repoUrl(), dest.toString()).start().waitFor();
}
```

## Secure
```java
private static final Pattern REPO_URL =
        Pattern.compile("https://github\\.com/[\\w.-]+/[\\w.-]+(\\.git)?");

@PostMapping("/import")
public void importRepo(@RequestBody ImportRequest req) throws Exception {
+++     if (!REPO_URL.matcher(req.repoUrl()).matches()) {
+++         throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
+++     }
    Path dest = Files.createTempDirectory("import");
+++     Process p = new ProcessBuilder("git", "clone", "--", req.repoUrl(), dest.toString()).start();
    if (!p.waitFor(2, TimeUnit.MINUTES)) p.destroyForcibly();
}
```

## Why
No shell is used, but `repoUrl = "--upload-pack=touch /tmp/pwned"` is interpreted by git as an option that runs a command — argument injection.

## Fix
Validate input against a strict pattern and place `--` before positional arguments.
