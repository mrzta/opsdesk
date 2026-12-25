package bridge

import (
	"bytes"
	"net/url"
	"unicode/utf8"

	"wintray/internal/toast"
)

// HandoverType is the COPYDATASTRUCT dwData value for a place handed to the running app.
const HandoverType uintptr = 0x4F44504C // "ODPL"

// MaxHandover is the largest hand-over payload accepted.
const MaxHandover = 300

// ParseArgs applies the single-argument rule: exactly one argument is --background or a
// place address toast.ParseLaunch accepts. Anything else is ignored and the app opens normally.
func ParseArgs(args []string, scheme string) (place string, background bool) {
	if len(args) != 2 {
		return "", false
	}
	if args[1] == "--background" {
		return "", true
	}
	place, ok := toast.ParseLaunch(args[1], scheme)
	if !ok {
		return "", false
	}
	return place, false
}

// HandoverData builds the small address payload sent with WM_COPYDATA.
func HandoverData(place, scheme string) ([]byte, bool) {
	if scheme == "" || !knownPlace(place) {
		return nil, false
	}
	raw := scheme + ":open?to=" + url.QueryEscape(place)
	if len(raw) > MaxHandover {
		return nil, false
	}
	return []byte(raw), true
}

// ParseHandover checks the message type and size and applies the same launch rule again.
func ParseHandover(kind uintptr, data []byte, scheme string) (string, bool) {
	if kind != HandoverType || len(data) == 0 || len(data) > MaxHandover ||
		!utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", false
	}
	return toast.ParseLaunch(string(data), scheme)
}
