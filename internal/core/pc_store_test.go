package core

import (
	"path/filepath"
	"testing"

	"github.com/mrzta/opsdesk/internal/jsonstate"
)

func TestPCCodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pc-vpn.json")
	s := NewPCStore(path)
	first, _, err := s.NewCode("pc")
	if err != nil {
		t.Fatal(err)
	}
	second, _, _ := s.NewCode("pc")
	if d, _ := s.UseCode(first); d != "" {
		t.Error("an earlier code for the same device still works")
	}
	saved := s.read()
	saved.Next = &Place{Endpoint: "a:1"} // as versions up to 4.3 announced it
	if err := jsonstate.WriteJSON(path, saved); err != nil {
		t.Fatal(err)
	}
	again := NewPCStore(path) // after a restart
	if d, _ := again.UseCode(" " + second[:9] + "  " + second[10:]); d != "pc" {
		t.Errorf("the code is for %q", d)
	}
	if d, _ := again.UseCode(second); d != "" {
		t.Error("a code worked twice")
	}
	if n := again.Next(); n == nil || n.Endpoint != "a:1" {
		t.Errorf("the move was forgotten: %v", n)
	}
	for range maxPCCodes + 5 {
		if _, _, err := again.NewCode(first); err != nil {
			t.Fatal(err)
		}
		first += "x"
	}
	if n := len(again.read().Codes); n != maxPCCodes {
		t.Errorf("%d codes kept", n)
	}
}
