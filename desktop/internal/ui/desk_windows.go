//go:build windows

package ui

import (
	"encoding/json"
	"time"
	"unsafe"

	"wintray/internal/core"
	"wintray/internal/desk/address"
	deskapp "wintray/internal/desk/app"
	"wintray/internal/desk/bridge"
	deskstore "wintray/internal/desk/store"
	"wintray/internal/toast"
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
	if state.manage.agent.Log != nil {
		state.manage.agent.Log.Printf(format, a...)
		return
	}
	appLog(format, a...)
}

// deskNote shows a notification from the full app's page, through the app's one registration.
func (state *appState) deskNote(m bridge.Message) {
	if state == nil || !state.toastReady || Muted(state.settings.MutedUntil, time.Now()) {
		return
	}
	if state.announced.told(m.ID, time.Now()) {
		return // the tray said it first
	}
	if !state.deskLimiter.Allow(time.Now()) {
		if !state.deskHeld {
			state.deskHeld = true
			state.logf("notifications held back: more than 10 in one minute")
		}
		return
	}
	err := toast.Show(state.toastApp, toast.Note{
		ID:     m.ID,
		Group:  "alerts",
		Title:  m.Title,
		Body:   m.Body,
		Open:   m.Open,
		Urgent: m.Urgent,
	})
	if err != nil {
		state.logf("a notification could not be shown: %v", err)
		return
	}
	state.announced.mark(time.Now(), m.ID)
}

func (state *appState) deskUnnote(id string) {
	if state == nil || !state.toastReady || id == "" {
		return
	}
	delete(state.announced, id)
	if err := toast.Remove(state.toastApp, "alerts", id); err != nil {
		state.logf("a notification could not be removed: %v", err)
	}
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
		openPage(state, PathFor(place))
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
	path := state.balloonPath
	state.balloonPath = ""
	switch {
	case path != "":
		handlePlace(state, PlaceFor(path))
	case state.winFail != "":
		openServer(state)
	default:
		showWindow(state)
	}
}
