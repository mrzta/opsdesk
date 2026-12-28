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

// View is which of the two WebView2 views is shown, and where. The client is the app: the VPN of this PC, which
// works without the server. The admin pages, for everything on the server, are only there when asked for.
type View int

const (
	// ViewClient: this PC's own VPN page fills the window.
	ViewClient View = iota
	// ViewAdmin: the admin pages, with the client's bar above them.
	ViewAdmin
	// ViewStart: the page that connects a PC with nothing on it yet, alone.
	ViewStart
)

// ViewFor decides the view. admin means the person opened the admin pages. empty means there is no VPN on this
// PC and no server that knows it.
func ViewFor(mode Mode, admin, empty bool) View {
	switch {
	case empty && mode != ModeReady && mode != ModeOffline:
		return ViewStart
	case admin:
		return ViewAdmin
	}
	return ViewClient
}

// ServerLine is why the admin pages cannot be used now.
func ServerLine(mode Mode, detail string) string {
	switch mode {
	case ModeNotSetUp:
		return brand.This.Name + " is not set up on this PC."
	case ModeSignedOut:
		return "Sign in to manage your server."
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
