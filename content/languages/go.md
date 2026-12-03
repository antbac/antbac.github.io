---
id: go
name: Go
ext: go
order: 6
frameworks: net/http, html/template, database/sql, os/exec, go/parser
memoryNote: Go checks slice, array and string bounds and collects garbage, so an out-of-bounds index panics instead of corrupting memory. Memory corruption returns through the unsafe package, cgo, and data races on slices, maps, strings and interface values.
---
