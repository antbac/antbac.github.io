<!--
Sources (checked 2026-12):
- mime/multipart Part.FileName: "the filename is passed through filepath.Base (which is platform dependent) before being returned": https://pkg.go.dev/mime/multipart#Part.FileName
- net/http Request.ParseMultipartForm (keeps maxMemory in memory, "the remainder stored on disk in temporary files"), MaxBytesReader, DetectContentType (WHATWG MIME sniffing, first 512 bytes): https://pkg.go.dev/net/http
- net/http FileServer sets Content-Type from the file extension (mime.TypeByExtension): https://pkg.go.dev/net/http#FileServer
- crypto/rand.Text (Go 1.24+, at least 128 bits of randomness): https://pkg.go.dev/crypto/rand#Text
- OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
Tested with Go 1.24.7 (httptest + multipart.Writer): the vulnerable handler stores evil.html in public/uploads and http.FileServer serves it as text/html; a filename of ../../escape.txt is reduced to escape.txt by Go and stays in the folder. The secure handler rejects HTML and SVG (sniffed as text/plain) and a 3 MB body (400), stores PNG and JPEG under random names with the extension it chose (an HTML file name with PNG bytes is saved as .png).
-->
# CWE-434
applicability: native
context: net/http multipart upload

## Vulnerable
```go
// Served with: http.Handle("/uploads/", http.StripPrefix("/uploads/", http.FileServer(http.Dir("public/uploads"))))
func uploadAvatar(w http.ResponseWriter, r *http.Request) {
	file, header, err := r.FormFile("avatar")
	if err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	defer file.Close()
>>> 	dst, err := os.Create(filepath.Join("public/uploads", header.Filename))
	if err != nil {
		http.Error(w, "could not save", http.StatusInternalServerError)
		return
	}
	defer dst.Close()
	io.Copy(dst, file)
	fmt.Fprintln(w, "uploaded")
}
```

## Secure
```go
var allowed = map[string]string{"image/png": ".png", "image/jpeg": ".jpg"}

func uploadAvatar(w http.ResponseWriter, r *http.Request) {
+++ 	r.Body = http.MaxBytesReader(w, r.Body, 2<<20) // 2 MB
	file, _, err := r.FormFile("avatar")
	if err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	defer file.Close()
+++ 	head := make([]byte, 512)
+++ 	n, _ := io.ReadFull(file, head)
+++ 	ext, ok := allowed[http.DetectContentType(head[:n])] // magic bytes, not the name
	if !ok {
		http.Error(w, "only PNG or JPEG", http.StatusBadRequest)
		return
	}
	file.Seek(0, io.SeekStart) // rewind after sniffing
+++ 	dst, err := os.Create(filepath.Join("/srv/app/uploads", rand.Text()+ext)) // crypto/rand, not served
	if err != nil {
		http.Error(w, "could not save", http.StatusInternalServerError)
		return
	}
	defer dst.Close()
	io.Copy(dst, file)
	w.WriteHeader(http.StatusCreated)
}
```

## Why
Go already strips directories from the upload's file name, so `../../main.go` can't escape the folder. The extension is still the attacker's choice: `evil.html` lands in `public/uploads`, and `http.FileServer` serves it as `text/html` from your domain, which is stored XSS. Nothing caps the size either; big uploads spill into temporary files on disk.

## Fix
`MaxBytesReader` caps the request. `DetectContentType` sniffs the first 512 bytes, and only PNG and JPEG are allowed (HTML and SVG sniff as text, so they're rejected). The server picks the name and the extension, and stores the file outside anything `FileServer` serves; send it back through a handler that sets `Content-Type` and `Content-Disposition` itself.
