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
No shell is used, but `repoUrl = "--upload-pack=touch /tmp/pwned"` is interpreted by git as an option naming a program to run — argument injection. In this exact call git then reads `dest` as the repository and stops, because the new empty directory isn't one, but the same option runs the named program as soon as git is given a local repository to clone from. Don't rely on argument order to save you: an option you didn't intend to pass is already the bug.

## Fix
Validate input against a strict pattern and place `--` before positional arguments.
