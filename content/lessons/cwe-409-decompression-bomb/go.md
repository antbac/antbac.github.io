# CWE-409
applicability: native
context: net/http, gzip-compressed metrics upload

## Vulnerable
```go
func uploadMetrics(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB per request
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		http.Error(w, "body must be gzip", http.StatusBadRequest)
		return
	}
	defer zr.Close()
>>> 	data, err := io.ReadAll(zr)
	var batch []Metric
	if err != nil || json.Unmarshal(data, &batch) != nil {
		http.Error(w, "bad batch", http.StatusBadRequest)
		return
	}
	store.Save(batch)
}
```

## Secure
```go
const maxDecoded = 10 << 20 // 10 MB after decompression

func uploadMetrics(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB per request
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		http.Error(w, "body must be gzip", http.StatusBadRequest)
		return
	}
	defer zr.Close()
+++ 	data, err := io.ReadAll(io.LimitReader(zr, maxDecoded+1))
+++ 	if err == nil && len(data) > maxDecoded {
+++ 		http.Error(w, "batch too large", http.StatusRequestEntityTooLarge)
		return
	}
	var batch []Metric
	if err != nil || json.Unmarshal(data, &batch) != nil {
		http.Error(w, "bad batch", http.StatusBadRequest)
		return
	}
	store.Save(batch)
}
```

## Why
`MaxBytesReader` caps what comes over the network, not what comes out of `gzip.Reader`. A 1 MB body of compressed zeros becomes about 1 GB, and `io.ReadAll` keeps growing its slice until it has all of it (or the process is killed). Go's `gzip.Reader` also reads concatenated gzip members one after another by default, so the ratio holds for the whole body.

## Fix
`io.LimitReader` returns end-of-file after `maxDecoded+1` bytes, so `io.ReadAll` never holds more than that. Reading one byte more than allowed tells "exactly at the limit" apart from "over it", and an oversized batch gets 413. The same applies to `json.NewDecoder(zr)`: wrap `zr` in the limit first.
