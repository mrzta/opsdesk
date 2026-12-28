package geo

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func buildTestDB(t *testing.T) string {
	t.Helper()
	// 1 v4 range: 203.0.113.0 - 203.0.113.255 -> "GB"
	// 1 v6 range: 2001:db8::/64 -> "US"
	v4Off := headerSize
	v6Off := v4Off + 10
	buf := make([]byte, v6Off+18)
	copy(buf[0:4], magic)
	binary.LittleEndian.PutUint32(buf[4:8], 1)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(v4Off))
	binary.LittleEndian.PutUint32(buf[12:16], 1)
	binary.LittleEndian.PutUint32(buf[16:20], uint32(v6Off))
	binary.LittleEndian.PutUint32(buf[20:24], 1)

	start4 := binary.BigEndian.Uint32(netip.MustParseAddr("203.0.113.0").AsSlice())
	end4 := binary.BigEndian.Uint32(netip.MustParseAddr("203.0.113.255").AsSlice())
	binary.LittleEndian.PutUint32(buf[v4Off:], start4)
	binary.LittleEndian.PutUint32(buf[v4Off+4:], end4)
	copy(buf[v4Off+8:v4Off+10], "GB")

	start6 := binary.BigEndian.Uint64(netip.MustParseAddr("2001:db8::").AsSlice()[:8])
	binary.LittleEndian.PutUint64(buf[v6Off:], start6)
	binary.LittleEndian.PutUint64(buf[v6Off+8:], start6)
	copy(buf[v6Off+16:v6Off+18], "US")

	p := filepath.Join(t.TempDir(), "countries.bin")
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLookup(t *testing.T) {
	p := buildTestDB(t)
	if got := Lookup("203.0.113.42", p); got != "GB" {
		t.Fatalf("v4 lookup = %q, want GB", got)
	}
	if got := Lookup("2001:db8::1", p); got != "US" {
		t.Fatalf("v6 lookup = %q, want US", got)
	}
	if got := Lookup("192.168.1.1", p); got != "" {
		t.Fatalf("private IP must return empty, got %q", got)
	}
	if got := Lookup("100.64.0.5", p); got != "" {
		t.Fatalf("CGNAT IP must return empty, got %q", got)
	}
	if got := Lookup("198.51.100.1", p); got != "" {
		t.Fatalf("miss must return empty, got %q", got)
	}
}
