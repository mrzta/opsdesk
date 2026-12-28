package app

import (
	"strings"

	"wintray/brand"
)

var notAnswering = brand.This.Name + " is not answering. Is the VPN on? If it is, restart the server on your hosting company's website. " +
	"The app tries again by itself."

const (
	linkSilent = "The server did not answer at this address. Let TCP port 8090 in, on your hosting company's website, under Firewall, " +
		"and try again. If you reach the server at another address, type that one here."
	vpnFirst = "The page of your server did not answer. The VPN may still work: answer the other window first."
)

// firstText asks about the certificate of a server whose address was typed: nothing else says who answers there. The installer
// shows the same code.
func firstText(pin string) string {
	return "Your server's black window showed a check code. Is it exactly this one?\n\n" + checkCode(pin) +
		"\n\nIf not, press Cancel: someone may be in between."
}

// changedText is for a server that shows another certificate than the one this PC remembers.
func changedText(pin string) string {
	return "This is another certificate than before. Did you reinstall the server? If not, stop: someone may be posing as your server.\n\n" +
		"If you did, its black window showed a new check code. Is it exactly this one?\n\n" + checkCode(pin)
}

// checkCode is a fingerprint as the installer and the phone show it: AB:CD:...
func checkCode(pin string) string {
	var pairs []string
	for ; len(pin) > 1; pin = pin[2:] {
		pairs = append(pairs, strings.ToUpper(pin[:2]))
	}
	return strings.Join(pairs, ":")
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
