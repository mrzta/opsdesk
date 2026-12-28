package helper

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := rpcRequest{Argv: []string{"status"}, Stdin: "aGVsbG8="}
	if err := SendFrame(&buf, in, MaxRequest); err != nil {
		t.Fatalf("SendFrame: %v", err)
	}
	var out rpcRequest
	if err := RecvFrame(&buf, &out, MaxRequest); err != nil {
		t.Fatalf("RecvFrame: %v", err)
	}
	if len(out.Argv) != 1 || out.Argv[0] != "status" || out.Stdin != "aGVsbG8=" {
		t.Fatalf("round trip mismatch: %+v", out)
	}
}
