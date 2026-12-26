//go:build windows

package app

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync/atomic"
	"time"

	"wintray/brand"
	"wintray/internal/desk/address"
	"wintray/internal/desk/bridge"
	"wintray/internal/desk/probe"
	"wintray/internal/desk/store"
	"wintray/internal/safe"
	webwindow "wintray/internal/window"
)

// Options are what the host gives the full app's view.
type Options struct {
	Parent       uintptr
	DataDir      string // the server view's browser folder
	SettingsPath string // settings.json (address, window place)
	Logf         func(format string, a ...any)
	OnBridge     func(bridge.Message)
	OnMode       func(mode Mode, line string)
	OnPlace      func()
	OnAddress    func(origin string)
	Pin          func(origin string) string // SHA-256 of the certificate the person accepted for it, or ""
	RunLater     func(func())
	Scheme       string
	OnZoom       func(factor float64)
	Covered      func() bool // the local VPN page is open over the full app
}

// Desk runs the full app's server view, start page, address checks and sign-in state.
type Desk struct {
	opts         Options
	parent       uintptr
	ctrl         *Controller
	settings     store.Settings
	settingsPath string
	startReason  string
	mode         Mode
	line         string
	probeGen     atomic.Uint64
	alive        atomic.Bool
	streamAway   bool
	goneAt       time.Time
	restarts     int
	sessionKnown bool
	signedIn     bool
	scheme       string
}

// New creates the full app view inside parent. It returns before the engine is ready.
func New(parent uintptr, opts Options) (*Desk, error) {
	if opts.Logf == nil {
		opts.Logf = func(format string, a ...any) { log.Printf("desk: "+format, a...) }
	}
	d := &Desk{opts: opts, parent: parent, settingsPath: opts.SettingsPath, mode: ModeStarting,
		scheme: webwindow.NormalizeScheme(opts.Scheme)}
	d.alive.Store(true)
	if opts.SettingsPath != "" {
		settings, err := store.Load(opts.SettingsPath)
		if err != nil {
			d.logf("settings could not be read: %v", err)
			if aside, aerr := store.SetAside(opts.SettingsPath); aerr != nil {
				d.logf("the damaged settings file could not be set aside and will be replaced: %v", aerr)
			} else {
				d.logf("the damaged settings file was kept as %s", aside)
			}
			d.startReason = "Your settings could not be read. Enter the address again."
			d.settings = store.Settings{}
		} else {
			d.settings = settings
		}
	}
	if err := d.startController(); err != nil {
		d.alive.Store(false)
		return nil, err
	}
	return d, nil
}

func (d *Desk) controllerOptions() ControllerOptions {
	return ControllerOptions{
		Logf:           d.logf,
		OnReady:        d.onReady,
		OnConnect:      d.onConnect,
		OnCancel:       func() { d.probeGen.Add(1) }, // "Change": stop trying the old address
		OnAway:         d.onPageAway,
		Pin:            d.pin,
		OnDesktop:      d.onDesktop,
		OnFailed:       d.onControllerFailed,
		OnGone:         d.onEngineGone,
		OnRenderFailed: d.onRenderFailed,
		OnBridge:       d.handleBridge,
		OnPlaceChanged: d.onPlaceChanged,
		RunLater:       d.opts.RunLater,
		DataDir:        d.opts.DataDir,
		Scheme:         d.scheme,
		OnZoom:         d.opts.OnZoom,
	}
}

func (d *Desk) startController() error {
	ctrl, err := NewController(d.parent, d.controllerOptions())
	if err != nil {
		return err
	}
	d.ctrl = ctrl
	return nil
}

func (d *Desk) logf(format string, a ...any) {
	if d.opts.Logf != nil {
		d.opts.Logf(format, a...)
	}
}

func (d *Desk) post(f func()) {
	if d.opts.RunLater != nil {
		d.opts.RunLater(f)
		return
	}
	f()
}

func (d *Desk) setMode(mode Mode, detail string) {
	line := ServerLine(mode, detail)
	if d.mode == mode && d.line == line {
		return
	}
	d.mode, d.line = mode, line
	if mode != ModeOffline {
		d.streamAway = false
	}
	if d.opts.OnMode != nil {
		d.opts.OnMode(mode, line)
	}
}

// Settings returns the full app's saved settings (UI thread).
func (d *Desk) Settings() store.Settings { return d.settings }

// SetScheme tells the start page the colour scheme chosen in the full app's page.
func (d *Desk) SetScheme(id string) {
	d.scheme = webwindow.NormalizeScheme(id)
	if d.ctrl != nil {
		d.ctrl.SetScheme(d.scheme)
	}
}

func (d *Desk) saveSettings() error {
	if d.settingsPath == "" {
		return errors.New("there is no settings file")
	}
	return store.Save(d.settingsPath, d.settings)
}

func (d *Desk) showStart(address, reason string) {
	d.sessionKnown = false
	d.streamAway = false
	if d.ctrl != nil && !d.ctrl.closed {
		d.ctrl.ShowStart(address, reason)
	}
	if strings.TrimSpace(address) == "" {
		d.setMode(ModeNotSetUp, "")
	} else if reason != "" {
		d.setMode(ModeUnreachable, reason)
	} else {
		d.setMode(ModeNotSetUp, "")
	}
}

func (d *Desk) openServer(origin string) {
	if d.ctrl == nil || d.ctrl.closed {
		return
	}
	d.sessionKnown = false
	d.ctrl.OpenServer(origin)
	d.setMode(ModeStarting, "")
}

func (d *Desk) onReady() {
	if d.ctrl == nil {
		return
	}
	if d.startReason != "" {
		reason := d.startReason
		d.startReason = ""
		d.showStart(d.settings.Address, reason)
		return
	}
	if d.settings.Address == "" {
		d.showStart("", "")
		return
	}
	origin, err := address.Parse(d.settings.Address)
	if err != nil {
		d.logf("[warn] saved address is not usable")
		d.showStart(d.settings.Address, "The saved address is not right. Enter it again.")
		return
	}
	if origin != d.settings.Address {
		d.settings.Address = origin
		if err := d.saveSettings(); err != nil {
			d.logf("settings could not be saved: %v", err)
		}
	}
	d.openServer(origin)
	gen, pin := d.probeGen.Add(1), d.pin(origin)
	d.goSafe("server check", func() {
		failure := checkServer(origin, pin)
		if failure == nil {
			return
		}
		d.post(func() {
			if gen != d.probeGen.Load() || d.ctrl == nil {
				return
			}
			d.logf("[warn] server not reachable: %s (%s)", failure.Reason, failure.Detail)
			if d.settings.SignedIn && failure.Kind != probe.BadCertificate {
				return // the app's own page is open: it says so itself and goes on when the server answers
			}
			d.serverAway(origin, failure.Reason, failure.Kind == probe.NoAnswer || failure.Kind == probe.NameNotFound)
		})
	}, nil)
}

// pin is asked on the UI thread, where the settings live.
func (d *Desk) pin(origin string) string {
	if d.opts.Pin == nil {
		return ""
	}
	return d.opts.Pin(origin)
}

func checkServer(origin, pin string) *probe.Failure {
	ctx, cancel := context.WithTimeout(context.Background(), probe.Timeout+5*time.Second)
	defer cancel()
	return probe.Check(ctx, origin, pin)
}

func (d *Desk) goSafe(what string, f func(), onPanic func()) {
	go func() {
		if !safe.Do(d.logf, what, f) && onPanic != nil {
			d.post(onPanic)
		}
	}()
}

func (d *Desk) onConnect(raw string) {
	gen, pin := d.probeGen.Add(1), ""
	if origin, err := address.Parse(raw); err == nil {
		pin = d.pin(origin)
	}
	d.goSafe("address check", func() { d.checkAddress(gen, raw, pin) }, func() {
		if gen == d.probeGen.Load() && d.ctrl != nil {
			d.showStart(raw, "The address could not be checked. Try again.")
		}
	})
}

func (d *Desk) checkAddress(gen uint64, raw, pin string) {
	origin, err := address.Parse(raw)
	if err != nil {
		d.post(func() {
			if gen != d.probeGen.Load() || d.ctrl == nil {
				return
			}
			d.logf("[warn] address refused")
			d.showStart(raw, err.Error())
		})
		return
	}
	failure := checkServer(origin, pin)
	d.post(func() {
		if gen != d.probeGen.Load() || d.ctrl == nil {
			return
		}
		if failure != nil {
			d.logf("[warn] server not usable: %s (%s)", failure.Reason, failure.Detail)
			d.serverAway(origin, failure.Reason, failure.Kind == probe.NoAnswer)
			return
		}
		d.useServer(origin)
	})
}

func (d *Desk) useServer(origin string) {
	if d.settings.Address != origin {
		previous := d.settings
		d.settings.Address, d.settings.SignedIn = origin, false // signing in was to the other server
		if err := d.saveSettings(); err != nil {
			d.logf("settings could not be saved: %v", err)
			d.settings = previous
			d.showStart(origin, "The address could not be saved. Try again.")
			return
		}
	} else {
		d.settings.Address = origin
	}
	d.logf("server reachable")
	if d.opts.OnAddress != nil {
		d.opts.OnAddress(origin)
	}
	d.openServer(origin)
	if d.ctrl != nil {
		d.ctrl.Focus()
	}
}

func (d *Desk) onPageAway(origin, reason string, retry bool) {
	if origin == "" || d.ctrl == nil {
		return
	}
	d.serverAway(origin, reason, retry)
}

func (d *Desk) serverAway(origin, reason string, retry bool) {
	gen := d.probeGen.Add(1)
	if d.ctrl == nil {
		return
	}
	if !retry {
		d.showStart(origin, reason)
		return
	}
	d.showStart(origin, notAnswering)
	pin := d.pin(origin)
	d.goSafe("server retry", func() {
		for n := 0; ; n++ {
			time.Sleep(retryPause(n))
			if gen != d.probeGen.Load() || !d.alive.Load() {
				return
			}
			failure := checkServer(origin, pin)
			if failure == nil {
				d.post(func() {
					if gen != d.probeGen.Load() || d.ctrl == nil {
						return
					}
					d.logf("server answers again")
					d.useServer(origin)
				})
				return
			}
			if failure.Kind != probe.NoAnswer && failure.Kind != probe.NameNotFound {
				d.post(func() {
					if gen != d.probeGen.Load() || d.ctrl == nil {
						return
					}
					d.logf("[warn] server not usable: %s (%s)", failure.Reason, failure.Detail)
					d.showStart(origin, failure.Reason)
				})
				return
			}
		}
	}, func() {
		if gen == d.probeGen.Load() && d.ctrl != nil {
			d.showStart(origin, reason)
		}
	})
}

func backoff(n int, first, most time.Duration) time.Duration {
	d := first
	for i := 0; i < n && d < most; i++ {
		d *= 2
	}
	if d > most {
		d = most
	}
	return d
}

func retryPause(n int) time.Duration { return backoff(n, 5*time.Second, time.Minute) }

func (d *Desk) onDesktop() {
	if d.ctrl == nil {
		return
	}
	if d.sessionKnown {
		if d.signedIn {
			d.setMode(ModeReady, "")
		} else {
			d.setMode(ModeSignedOut, "")
		}
		return
	}
	d.setMode(ModeStarting, "")
}

func (d *Desk) handleBridge(msg bridge.Message) {
	switch msg.Action {
	case "session":
		if !msg.On && (d.signedIn || (d.settings.SignedIn && !d.sessionKnown)) {
			d.logf("[info] sign-in: ended")
		}
		d.sessionKnown, d.signedIn = true, msg.On
		if msg.On && !d.settings.SignedIn {
			d.settings.SignedIn = true
			if err := d.saveSettings(); err != nil {
				d.logf("settings could not be saved: %v", err)
			}
		}
		if d.ctrl != nil && d.ctrl.onDesktop {
			if msg.On {
				d.setMode(ModeReady, "")
			} else {
				d.setMode(ModeSignedOut, "")
			}
		}
	case "vpn":
		if d.opts.OnBridge != nil {
			d.opts.OnBridge(msg)
		}
	case "offline":
		d.onStreamOffline(msg.On)
	default:
		if d.opts.OnBridge != nil {
			d.opts.OnBridge(msg)
		}
	}
}

// onStreamOffline follows what the full app's page reports about its live link. It only
// changes the program's own mode and server line; the server page gets no new power.
func (d *Desk) onStreamOffline(down bool) {
	if d.ctrl == nil || d.ctrl.closed {
		return
	}
	if down {
		// Only the VPN page needs the line; any other page says it itself and keeps what is typed there.
		if d.mode != ModeReady || d.opts.Covered == nil || !d.opts.Covered() {
			return
		}
		d.streamAway = true
		d.setMode(ModeOffline, notAnswering)
		return
	}
	if !d.streamAway {
		return
	}
	d.streamAway = false
	if d.mode == ModeOffline {
		d.setMode(ModeReady, "")
	}
}

func (d *Desk) onPlaceChanged() {
	if d.opts.OnPlace != nil {
		d.opts.OnPlace()
	}
}

func (d *Desk) onControllerFailed(reason string) {
	d.logf("the page engine could not be used: %s", reason)
	d.setMode(ModeUnreachable, brand.This.Name+" could not open its page.")
}

func (d *Desk) onRenderFailed() {
	d.showStart(d.settings.Address, "The page stopped working. Try again.")
}

const maxEngineRestarts = 3

func (d *Desk) onEngineGone() {
	if !d.alive.Load() {
		return
	}
	if d.ctrl != nil {
		d.ctrl.Destroy()
		d.ctrl = nil
	}
	if time.Since(d.goneAt) > 30*time.Minute {
		d.restarts = 0
	}
	d.goneAt = time.Now()
	if d.restarts >= maxEngineRestarts {
		d.logf("the page engine stopped %d times; leaving the VPN view", d.restarts+1)
		d.setMode(ModeUnreachable, brand.This.Name+"'s page engine stopped. Start the app again.")
		return
	}
	pause := backoff(d.restarts, time.Second, 10*time.Second)
	d.restarts++
	d.logf("[warn] starting the page engine again in %s", pause)
	time.AfterFunc(pause, func() {
		d.post(func() {
			if !d.alive.Load() || d.ctrl != nil {
				return
			}
			if err := d.startController(); err != nil {
				d.logf("the page engine could not start again: %v", err)
				d.setMode(ModeUnreachable, brand.This.Name+" could not open its page.")
			}
		})
	})
}

// SetAddress saves an address chosen by the VPN setup and opens it when the page is ready.
func (d *Desk) SetAddress(raw string) {
	origin, err := address.Parse(raw)
	if err != nil || origin == d.settings.Address {
		return
	}
	d.settings.Address, d.settings.SignedIn = origin, false
	if err := d.saveSettings(); err != nil {
		d.logf("settings could not be saved: %v", err)
		return
	}
	if d.ctrl != nil && d.ctrl.ready && !d.ctrl.closed {
		d.onReady()
	}
}

// Retry runs the server address/start check again after "Try again".
func (d *Desk) Retry() {
	if d.ctrl == nil || d.ctrl.closed || d.ctrl.failed {
		if d.ctrl != nil {
			d.ctrl.Destroy()
			d.ctrl = nil
		}
		if err := d.startController(); err != nil {
			d.logf("the page engine could not start again: %v", err)
			d.setMode(ModeUnreachable, brand.This.Name+" could not open its page.")
		}
		return
	}
	d.onReady()
}

// GoPlace opens a place from a notification click.
func (d *Desk) GoPlace(place string) {
	if d.ctrl != nil {
		d.ctrl.GoPlace(place)
	}
}

// PostDesktop sends text (update state, host flag) to the full app page.
func (d *Desk) PostDesktop(text string) {
	if d.ctrl != nil {
		d.ctrl.PostDesktop(text)
	}
}

// PendingTimer runs the pending place check timer.
func (d *Desk) PendingTimer() {
	if d.ctrl != nil {
		d.ctrl.PendingTimer()
	}
}

func (d *Desk) SetBounds(x, y, width, height int32) {
	if d.ctrl != nil {
		d.ctrl.SetBounds(x, y, width, height)
	}
}

func (d *Desk) SetVisible(visible bool) {
	if d.ctrl != nil {
		d.ctrl.SetVisible(visible)
	}
}

func (d *Desk) Moved() {
	if d.ctrl != nil {
		d.ctrl.Moved()
	}
}

func (d *Desk) Focus() {
	if d.ctrl != nil {
		d.ctrl.Focus()
	}
}

func (d *Desk) Destroy() {
	d.alive.Store(false)
	if d.ctrl != nil {
		d.ctrl.Destroy()
		d.ctrl = nil
	}
}
