package app

import (
	"testing"

	"wintray/brand"
)

func TestViewFor(t *testing.T) {
	for mode := ModeStarting; mode <= ModeOffline; mode++ {
		// The VPN page is always first, whatever the server does.
		if got := ViewFor(mode, false, false); got != ViewClient {
			t.Errorf("mode %d: %v, want the client", mode, got)
		}
		if got := ViewFor(mode, true, false); got != ViewAdmin {
			t.Errorf("mode %d, admin asked: %v", mode, got)
		}
		want := ViewStart
		if mode == ModeReady || mode == ModeOffline {
			want = ViewClient
		}
		if got := ViewFor(mode, false, true); got != want {
			t.Errorf("mode %d, nothing set up: %v, want %v", mode, got, want)
		}
	}
	for mode, want := range map[Mode]string{
		ModeReady: "", ModeStarting: "", ModeNotSetUp: "OpsDesk is not set up on this PC.",
		ModeSignedOut: "Sign in to manage your server.", ModeUnreachable: "OpsDesk cannot be reached.",
	} {
		if got := ServerLine(mode, ""); got != want {
			t.Errorf("mode %d: %q, want %q", mode, got, want)
		}
	}
	if got := ServerLine(ModeUnreachable, notAnswering); got != notAnswering {
		t.Fatalf("ServerLine with the retry line = %q, want %q", got, notAnswering)
	}
	if got := ServerLine(ModeUnreachable, "Is the VPN on?"); got != brand.This.Name+" cannot be reached. Is the VPN on?" {
		t.Fatalf("ServerLine with detail = %q", got)
	}
}
