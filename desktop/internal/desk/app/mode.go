package app

import (
	"strings"

	"wintray/brand"
)

var notAnswering = brand.This.Name + " is not answering. Is the VPN on? Trying again by itself."

var linkSilent = "The server did not answer at this address. If it is a rented server, let TCP port 8090 in, in the firewall on your " +
	"provider's website, and try again. If you reach it at another address, type that one here."

// changedText is for a server that shows another certificate than the one this PC remembers.
func changedText(pin string) string {
	return "This server's certificate is not the one from before. That is normal after a new install or a new certificate. " +
		"If nobody did that, someone may be posing as your server. The new one starts with " + pin[:16] + "."
}

// Mode is how far the full app's server view is from being usable.
type Mode int

const (
	// ModeStarting: the server check or page load is still going on.
	ModeStarting Mode = iota
	// ModeNotSetUp: no OpsDesk address has been saved yet.
	ModeNotSetUp
	// ModeUnreachable: the saved server did not answer or could not be loaded.
	ModeUnreachable
	// ModeSignedOut: the desktop page is open, but nobody is signed in.
	ModeSignedOut
	// ModeReady: the desktop page is open and signed in.
	ModeReady
	// ModeOffline: the desktop page is open, but its server has stopped answering. The page stays.
	ModeOffline
)

// View is which of the two WebView2 views is shown, and where.
type View int

const (
	// ViewDesk: the full app alone.
	ViewDesk View = iota
	// ViewRight: the VPN view fills the area right of the side menu.
	ViewRight
	// ViewFull: the VPN view fills the window.
	ViewFull
)

// ViewFor decides the view for the current desk mode. vpnConnected means the VPN is up now.
// revealed means the person pressed "Try again" or "Sign in" on the VPN line and is looking at
// the start or sign-in page. everSignedIn is whether someone has signed in on this PC before.
func ViewFor(mode Mode, vpnConnected, vpnSelected, revealed, everSignedIn bool) View {
	if mode == ModeReady || mode == ModeOffline {
		if vpnSelected {
			return ViewRight
		}
		return ViewDesk
	}
	if revealed {
		return ViewDesk
	}
	// The app's screens are inside it: once someone has signed in here, they are there from the start.
	if mode == ModeStarting && everSignedIn {
		if vpnSelected {
			return ViewRight
		}
		return ViewDesk
	}
	if mode == ModeStarting {
		if vpnConnected && vpnSelected {
			return ViewRight
		}
		if vpnConnected {
			return ViewDesk
		}
		return ViewFull
	}
	// The server answered, so its sign-in page is what is needed; the VPN page alone looked as if the app was gone.
	if mode == ModeSignedOut && (vpnConnected || everSignedIn) {
		return ViewDesk
	}
	return ViewFull
}

// ServerLine is the plain line the VPN view shows while the full app cannot be used.
func ServerLine(mode Mode, detail string) string {
	switch mode {
	case ModeNotSetUp:
		return brand.This.Name + " is not set up on this PC."
	case ModeSignedOut:
		return "Sign in to use everything else."
	case ModeUnreachable, ModeOffline:
		if detail == "" {
			return brand.This.Name + " cannot be reached."
		}
		if strings.HasPrefix(detail, brand.This.Name) {
			return detail
		}
		return brand.This.Name + " cannot be reached. " + detail
	}
	return ""
}

// ServerButton is the line's button: sign in when signed out, otherwise try the server again.
func ServerButton(mode Mode) string {
	if mode == ModeSignedOut {
		return "Sign in"
	}
	return "Try again"
}
