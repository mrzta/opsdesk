package app

import (
	"testing"

	"wintray/brand"
)

func TestViewFor(t *testing.T) {
	cases := []struct {
		name         string
		mode         Mode
		vpnConnected bool
		vpnSelected  bool
		revealed     bool
		everSignedIn bool
		want         View
		line         string
		button       string
	}{
		{"starting with vpn off fills window", ModeStarting, false, false, false, false, ViewFull, "", "Try again"},
		{"starting with vpn on shows desk", ModeStarting, true, false, false, false, ViewDesk, "", "Try again"},
		{"starting with vpn selected shows it", ModeStarting, true, true, false, false, ViewRight, "", "Try again"},
		{"starting revealed shows desk", ModeStarting, false, false, true, false, ViewDesk, "", "Try again"},
		{"ready hides vpn", ModeReady, true, false, false, false, ViewDesk, "", "Try again"},
		{"ready with vpn selected", ModeReady, true, true, false, false, ViewRight, "", "Try again"},
		{"ready ignores revealed", ModeReady, true, false, true, false, ViewDesk, "", "Try again"},
		{"not set up fills window", ModeNotSetUp, false, false, false, false, ViewFull, "OpsDesk is not set up on this PC.", "Try again"},
		{"not set up revealed", ModeNotSetUp, false, false, true, false, ViewDesk, "OpsDesk is not set up on this PC.", "Try again"},
		{"signed out fills window", ModeSignedOut, false, false, false, false, ViewFull, "Sign in to use everything else.", "Sign in"},
		{"signed out with vpn and never signed in opens sign in", ModeSignedOut, true, false, false, false, ViewDesk, "Sign in to use everything else.", "Sign in"},
		{"signed out after signing in before opens sign in", ModeSignedOut, true, false, false, true, ViewDesk, "Sign in to use everything else.", "Sign in"},
		{"signed out revealed", ModeSignedOut, true, false, true, true, ViewDesk, "Sign in to use everything else.", "Sign in"},
		{"unreachable fills window", ModeUnreachable, true, true, false, false, ViewFull, "OpsDesk cannot be reached. Is the VPN on?", "Try again"},
		{"signed in before: own screens from the start", ModeStarting, false, false, false, true, ViewDesk, "", "Try again"},
		{"signed in before, vpn off: vpn beside the menu", ModeStarting, false, true, false, true, ViewRight, "", "Try again"},
		{"offline keeps the page", ModeOffline, false, false, false, true, ViewDesk, "OpsDesk cannot be reached.", "Try again"},
		{"offline keeps the menu beside the vpn", ModeOffline, false, true, false, true, ViewRight, "OpsDesk cannot be reached.", "Try again"},
		{"unreachable without detail", ModeUnreachable, false, false, false, false, ViewFull, "OpsDesk cannot be reached.", "Try again"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ViewFor(c.mode, c.vpnConnected, c.vpnSelected, c.revealed, c.everSignedIn); got != c.want {
				t.Fatalf("ViewFor = %v, want %v", got, c.want)
			}
			detail := ""
			if c.mode == ModeUnreachable && c.line != "OpsDesk cannot be reached." {
				detail = "Is the VPN on?"
			}
			if got := ServerLine(c.mode, detail); got != c.line {
				t.Fatalf("ServerLine = %q, want %q", got, c.line)
			}
			if got := ServerButton(c.mode); got != c.button {
				t.Fatalf("ServerButton = %q, want %q", got, c.button)
			}
		})
	}
	if got := ServerLine(ModeUnreachable, notAnswering); got != notAnswering {
		t.Fatalf("ServerLine with the retry line = %q, want %q", got, notAnswering)
	}
	if got := ServerLine(ModeUnreachable, "Is the VPN on?"); got != brand.This.Name+" cannot be reached. Is the VPN on?" {
		t.Fatalf("ServerLine with detail = %q", got)
	}
}
