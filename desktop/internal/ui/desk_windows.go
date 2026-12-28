//go:build windows

package ui

import (
	"encoding/json"
	"unsafe"

	"wintray/internal/core"
	"wintray/internal/desk/address"
	deskapp "wintray/internal/desk/app"
	"wintray/internal/desk/bridge"
	deskstore "wintray/internal/desk/store"
)

type copyData struct {
	Kind uintptr
	Size uint32
	_    uint32
	Data uintptr
}

const (
	wmCopyData      = 0x004A
	smtoAbortIfHung = 0x0002
)

func (state *appState) logf(format string, a ...any) {
	if state == nil {
		return
	}
	if state.appLog != nil {
		state.appLog.Logf(format, a...)
		return
	}
	appLog(format, a...)
}

// sendDeskUpdate tells the full app's version row what the app's one updater is doing.
// The host flag is sent along, because only this program has the "This PC's VPN" place.
// syncDeskAddress keeps the full app's saved server address in step with the VPN setup.
func syncDeskAddress(state *appState, raw string) {
	origin, err := address.Parse(raw)
	if err != nil {
		return
	}
	path := deskSettingsPath()
	if path == "" {
		return
	}
	current, err := deskstore.Load(path)
	if err != nil {
		state.logf("desk settings could not be read: %v", err)
		return
	}
	if current.Address == origin {
		if state.win != nil && state.win.desk != nil {
			state.win.desk.SetAddress(origin)
		}
		return
	}
	current.Address, current.PinSHA256, current.SignedIn = origin, "", false // signing in was to the other server
	if err := deskstore.Save(path, current); err != nil {
		state.logf("desk settings could not be saved: %v", err)
		return
	}
	if state.win != nil && state.win.desk != nil {
		state.win.desk.SetAddress(origin)
	}
}

func sendDeskUpdate(state *appState) {
	sendDeskUpdateForce(state, false)
}

func sendDeskUpdateForce(state *appState, force bool) {
	if state == nil || state.win == nil || state.win.desk == nil {
		return
	}
	u := &state.upd
	row := VersionRow{Off: u.with.Off(), Said: u.said, Waiting: u.waiting,
		Checking: u.checking, Installing: u.installing, Busy: u.busy}
	if state.status != nil && state.status.Tray != nil && state.status.Tray.Version != "" &&
		u.with.Newer(state.status.Tray.Version) && !u.behind {
		row.Next = state.status.Tray.Version
	}
	if u.staged != nil {
		row.Staged = u.staged.Version
	}
	stateWord, next, text := row.State()
	raw, err := json.Marshal(map[string]any{
		"host": map[string]any{
			"vpn":                state.win.ctrl != nil,
			"up":                 state.win.vpnConnected(),
			"section":            state.win.hostSection(),
			"notifications":      state.toastReady,
			"notificationReason": state.notificationReason,
		},
		"update": map[string]string{
			"version": core.Version,
			"state":   stateWord,
			"next":    next,
			"text":    text,
		},
	})
	if err != nil {
		return
	}
	message := string(raw)
	if !force && state.win.deskUpdateText == message {
		return
	}
	state.win.deskUpdateText = message
	state.win.desk.PostDesktop(message)
}

// receivePlace handles WM_COPYDATA: a place handed over by a second start (a notification click).
func receivePlace(state *appState, lparam uintptr) uintptr {
	if state == nil || lparam == 0 {
		return 0
	}
	cs := (*copyData)(windowsPointer(lparam))
	if cs.Kind != bridge.HandoverType || cs.Size == 0 || cs.Size > bridge.MaxHandover || cs.Data == 0 {
		return 0
	}
	data := unsafe.Slice((*byte)(windowsPointer(cs.Data)), int(cs.Size))
	place, ok := bridge.ParseHandover(cs.Kind, data, toastScheme)
	if !ok {
		return 0
	}
	handlePlace(state, place)
	return 1
}

// handlePlace shows a place in the full app, or in the browser when this window has none.
func handlePlace(state *appState, place string) {
	if state == nil || place == "" {
		return
	}
	showWindow(state)
	h := state.win
	switch {
	case state.winFail != "" || (h != nil && h.desk == nil && !h.wiping):
		openPage(state, "/app")
		return
	case h == nil || h.desk == nil:
		state.earlyPlace = place
		return
	}
	if place == "#/pc" {
		h.vpnSelected = true
		h.revealed = false
		h.section = "vpn"
		h.layout()
		h.focusActive()
		sendDeskUpdate(state)
		return
	}
	if h.deskMode == deskapp.ModeReady || h.deskMode == deskapp.ModeOffline {
		h.vpnSelected = false // the VPN page must not cover the place
		h.layout()
	}
	h.desk.GoPlace(place)
	h.focusActive()
	sendDeskUpdate(state)
}

// clickedBalloon opens what the last balloon was about. Toasts carry their own place; only the
// old-style balloon, the fallback, has to be remembered.
func clickedBalloon(state *appState) {
	place := state.balloonPlace
	state.balloonPlace = ""
	switch {
	case place != "":
		handlePlace(state, place)
	case state.winFail != "":
		openServer(state)
	default:
		showWindow(state)
	}
}
