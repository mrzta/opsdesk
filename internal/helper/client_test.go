package helper

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := Request{Argv: []string{"status"}, Stdin: []byte("hello")}
	if err := SendFrame(&buf, in, MaxRequest); err != nil {
		t.Fatalf("SendFrame: %v", err)
	}
	var out Request
	if err := RecvFrame(&buf, &out, MaxRequest); err != nil {
		t.Fatalf("RecvFrame: %v", err)
	}
	if len(out.Argv) != 1 || out.Argv[0] != "status" || string(out.Stdin) != "hello" {
		t.Fatalf("round trip mismatch: %+v", out)
	}
}
