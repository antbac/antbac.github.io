# CWE-494
applicability: native
context: build tool that installs a scanner on the CI server

## Vulnerable
```go
func runScanner(ctx context.Context) error {
>>> 	script := "curl -fsSL https://get.scanner.example/install.sh | bash"
	cmd := exec.CommandContext(ctx, "bash", "-c", script)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
```

## Secure
```go
const (
+++ 	scannerURL    = "https://get.scanner.example/v2.3.1/scanner-linux-amd64"
+++ 	scannerSHA256 = "f2c6d0f1d06e86a423d2d2c44a145b80bd1f4d3dd6982d7881d22ee9a8c15a24"
)

func runScanner(ctx context.Context) error {
	bin, err := download(ctx, scannerURL) // returns []byte
	if err != nil {
		return err
	}
+++ 	if sum := sha256.Sum256(bin); hex.EncodeToString(sum[:]) != scannerSHA256 {
+++ 		return errors.New("scanner: unexpected checksum, not running it")
+++ 	}
	path := filepath.Join(privateDir, "scanner")
	if err := os.WriteFile(path, bin, 0o700); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, path, "scan", ".")
+++ 	cmd.Env = []string{"PATH=" + os.Getenv("PATH")} // no CI secrets
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
```

## Why
`curl | bash` runs whatever the server sends at that moment. Every build asks again, so a script that was harmless when you read it can be different tonight. And a CI server is a rewarding place to run code: its environment variables often hold the keys for publishing and deploying. This is how the Codecov attack worked.

## Fix
The build names one version and contains the hash of that exact file, so a changed download stops the build instead of running. An upgrade is now a visible change to two lines that somebody reviews. The scanner also gets an almost empty environment, so even a bad version isn't simply handed the secrets there. It can still read files that the build user can read, so the hash remains the main defence.
