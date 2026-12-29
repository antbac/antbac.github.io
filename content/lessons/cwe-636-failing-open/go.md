# CWE-636
applicability: native
context: Package index that checks an image's "owner" label before publishing (modelled on CVE-2026-45781)

## Vulnerable
```go
func verifyOwner(ctx context.Context, image, publisher string) error {
	labels, err := fetchLabels(ctx, image)
	if errors.Is(err, errRateLimited) {
		log.Printf("registry is busy, skipping owner check for %s", image)
>>> 		return nil
	}
	if err != nil {
		return fmt.Errorf("read labels of %s: %w", image, err)
	}
	if labels["owner"] != publisher {
		return errNotOwner
	}
	return nil
}
```

## Secure
```go
func verifyOwner(ctx context.Context, image, publisher string) error {
	labels, err := fetchLabels(ctx, image)
	if errors.Is(err, errRateLimited) {
+++ 		return fmt.Errorf("owner of %s not checked, try again later: %w", image, err)
	}
	if err != nil {
		return fmt.Errorf("read labels of %s: %w", image, err)
	}
	if labels["owner"] != publisher {
		return errNotOwner
	}
	return nil
}
```

## Why
In Go, a `nil` error means "all good", and here it is returned for a check that never ran. The image registry limits how often *your* server may ask, so an attacker submits image after image until your server has used up its quota and gets `429 Too Many Requests`. Then they publish someone else's image under their own name. On a busy day they don't even have to do that much. The other errors are handled correctly, which makes this one easy to miss in review.

## Fix
"Too busy to check" is now an error like any other, so the caller stops the publication. Because it is wrapped with `%w`, the caller can still recognise `errRateLimited` with `errors.Is`, and answer `503` or put the job in a queue and retry. Slower publishing is a nuisance; a package with a false owner is a break-in.
