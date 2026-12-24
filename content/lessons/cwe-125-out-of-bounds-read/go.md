<!--
Tested with Go 1.27.5 over net.Pipe: after one connection sends a 29-byte payload containing "SECRET-TOKEN", a second packet of "bird" that claims 4,096 bytes gets 4,096 bytes back, secret included, from the pooled buffer and with no panic. The secure version echoes a correct 29-byte payload and rejects the 4,096-byte claim. go vet reports nothing.
-->
# CWE-125
applicability: limited
context: sync.Pool buffer, reslicing up to cap

## Vulnerable
```go
var bufPool = sync.Pool{New: func() any { b := make([]byte, 64*1024); return &b }}

// handleHeartbeat echoes the payload of a [2-byte length][payload] packet.
func handleHeartbeat(conn net.Conn) error {
	bp := bufPool.Get().(*[]byte) // shared by every connection
	defer bufPool.Put(bp)
	buf := *bp
	n, err := conn.Read(buf)
	if err != nil || n < 2 {
		return err
	}
	packet := buf[:n]
	claimed := int(binary.BigEndian.Uint16(packet))
>>> 	_, err = conn.Write(packet[2 : 2+claimed]) // may reach past len(packet), up to cap
	return err
}
```

## Secure
```go
var bufPool = sync.Pool{New: func() any { b := make([]byte, 64*1024); return &b }}

func handleHeartbeat(conn net.Conn) error {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	n, err := conn.Read(buf)
	if err != nil || n < 2 {
		return err
	}
+++ 	packet := buf[:n:n] // cap is n too, so reslicing past the data panics
	claimed := int(binary.BigEndian.Uint16(packet))
+++ 	if claimed > len(packet)-2 {
+++ 		return errors.New("heartbeat length exceeds packet") // drop it, as RFC 6520 says
+++ 	}
	_, err = conn.Write(packet[2 : 2+claimed])
	return err
}
```

## Why
Go's bounds check on `s[low:high]` compares `high` with the slice's *capacity*, not its length. `buf[:n]` shortens the length to what arrived, but the capacity is still 64 KB, so `packet[2:2+claimed]` quietly returns bytes the pool's previous borrower left behind. Send `bird` and claim 4,096 bytes, and you get 4 bytes of bird plus 4,092 bytes of somebody else's request. No `unsafe`, no panic: Heartbleed in a memory-safe language.

## Fix
Compare the claimed length with what actually arrived, and drop the packet if it doesn't fit. The full slice expression `buf[:n:n]` also caps the capacity at `n`, so any reslice past the received data panics instead of leaking. (A real server would also buffer until a whole frame has arrived, since one `Read` can return part of a message.)
