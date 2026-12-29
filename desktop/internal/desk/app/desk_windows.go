//go:build windows

package app

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wintray/brand"
	"wintray/internal/desk/address"
	"wintray/internal/desk/bridge"
	"wintray/internal/desk/link"
	"wintray/internal/desk/probe"
	"wintray/internal/desk/store"
	"wintray/internal/safe"
	"wintray/internal/vpn/wire"
)

// Options are what the host gives the full app's view.
type Options struct {
	Parent       uintptr
	DataDir      string // the server view's browser folder
	SettingsPath string // settings.json (address, window place)
	Logf         func(format string, a ...any)
	OnBridge     func(bridge.Message)
	OnMode       func(mode Mode, line string)
	OnAddress    func(origin, pin string)
	OnCode       func(code, origin string)  // the VPN of a new server; origin is "" when its page is not open here
	OnSignedIn   func(origin, pin string)   // somebody typed this server's name, and is signed in to it now
	OnOther      func(what string)          // the start page's two other ways in, "code" and "file", and "state", "check" and "install" for the app's update
	Pin          func(origin string) string // SHA-256 of the certificate the person accepted for it, or ""
	RunLater     func(func())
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
	done         chan struct{}
	streamAway   bool
	goneAt       time.Time
	restarts     int
	sessionKnown bool
	signedIn     bool
	link         link.Link // of a new server, until someone is signed in to it. Never saved
	offer        offer
	typed        bool      // the person typed a server's name, not a link, and nobody was signed in to it yet
	findAt       time.Time // when Find may look again
}

// offer is a server whose certificate the start page asks about.
type offer struct{ origin, pin string }

// New creates the full app view inside parent. It returns before the engine is ready.
func New(parent uintptr, opts Options) (*Desk, error) {
	if opts.Logf == nil {
		opts.Logf = func(format string, a ...any) { log.Printf("desk: "+format, a...) }
	}
	d := &Desk{opts: opts, parent: parent, settingsPath: opts.SettingsPath, mode: ModeStarting,
		done: make(chan struct{})}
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
		OnCancel:       d.onCancel,
		OnTrust:        d.onTrust,
		OnOther:        d.opts.OnOther,
		OnAway:         d.onPageAway,
		Pin:            d.pin,
		OnDesktop:      d.onDesktop,
		OnFailed:       d.onControllerFailed,
		OnGone:         d.onEngineGone,
		OnRenderFailed: d.onRenderFailed,
		OnBridge:       d.handleBridge,
		RunLater:       d.opts.RunLater,
		DataDir:        d.opts.DataDir,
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

func (d *Desk) saveSettings() error {
	if d.settingsPath == "" {
		return errors.New("there is no settings file")
	}
	return store.Save(d.settingsPath, d.settings)
}

func (d *Desk) showStart(address, reason string) { d.showStartWith(address, reason, false) }

func (d *Desk) showStartWith(address, reason string, trust bool) {
	d.sessionKnown = false
	d.streamAway = false
	if d.ctrl != nil && !d.ctrl.closed {
		d.ctrl.ShowStart(address, reason, trust)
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
	token := ""
	if d.link.Origin == origin && !d.settings.SignedIn {
		token = d.link.Token
	}
	d.ctrl.OpenServer(origin, token)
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
	if d.opts.Pin != nil {
		if pin := d.opts.Pin(origin); pin != "" {
			return pin
		}
	}
	if d.settings.Address == origin {
		return d.settings.PinSHA256
	}
	return ""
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
	if wire.IsCode(raw) && d.opts.OnCode != nil {
		d.probeGen.Add(1)
		d.showStart(d.settings.Address, "") // the code is never shown or kept here
		d.opts.OnCode(raw, "")
		return
	}
	d.offer, d.typed = offer{}, !link.Is(raw)
	gen := d.probeGen.Add(1)
	var origins []string
	var err error
	if link.Is(raw) {
		if d.link, err = link.Parse(raw); err == nil && d.link.OnlyThere() {
			d.link, err = link.Link{}, errors.New("This link only opens on the server itself. Run the installer on the server once more: it then shows a link for this PC.")
		}
		if raw = ""; err == nil {
			raw, origins = d.link.Origin, []string{d.link.Origin}
		}
	} else {
		origins, err = address.Candidates(raw)
	}
	if err != nil {
		d.logf("[warn] address refused")
		d.showStart(raw, err.Error())
		return
	}
	// A link that was pasted before stays good for another address of the same server: its certificate says so.
	tries := make([]offer, len(origins))
	for i, origin := range origins {
		if tries[i] = (offer{origin, d.link.Cert}); d.link.Cert == "" {
			tries[i].pin = d.pin(origin)
		}
	}
	d.goSafe("address check", func() { d.checkAddress(gen, tries) }, func() {
		if gen == d.probeGen.Load() && d.ctrl != nil {
			d.showStart(raw, "The address could not be checked. Try again.")
		}
	})
}

// onCancel is "Change address", or the no to a certificate: a link without a fingerprint is of no more use then.
func (d *Desk) onCancel() {
	d.probeGen.Add(1)
	d.typed = false
	if d.offer != (offer{}) {
		d.offer, d.link = offer{}, link.Link{}
	}
}

// onTrust is the person's yes to the certificate the start page showed.
func (d *Desk) onTrust() {
	o := d.offer
	d.offer = offer{}
	if o.origin == "" {
		d.showStart(d.settings.Address, "")
		return
	}
	d.checked(o, nil, "")
}

// Connect does what the start page does with a pasted link or a typed address.
func (d *Desk) Connect(raw string) { d.onConnect(raw) }

// checkAddress tries the addresses side by side and goes on with the best answer.
func (d *Desk) checkAddress(gen uint64, tries []offer) {
	failures, own := make([]*probe.Failure, len(tries)), make([]string, len(tries))
	var wait sync.WaitGroup
	for i, t := range tries {
		wait.Go(func() {
			if !safe.Do(d.logf, "address check", func() {
				if failures[i] = checkServer(t.origin, t.pin); failures[i] != nil && failures[i].Kind == probe.BadCertificate {
					ctx, cancel := context.WithTimeout(context.Background(), probe.Timeout+5*time.Second)
					defer cancel()
					own[i] = probe.OwnCertificate(ctx, t.origin)
				}
			}) {
				failures[i] = &probe.Failure{Kind: probe.NotOpsDesk, Reason: "The address could not be checked. Try again."}
			}
		})
	}
	wait.Wait()
	at := best(failures, own)
	d.post(func() {
		if gen != d.probeGen.Load() || d.ctrl == nil {
			return
		}
		d.checked(tries[at], failures[at], own[at])
	})
}

// best picks an address that works, then one with a certificate the server made itself, then the first.
func best(failures []*probe.Failure, own []string) int {
	for i, f := range failures {
		if f == nil {
			return i
		}
	}
	for i, pin := range own {
		if pin != "" {
			return i
		}
	}
	return 0
}

func (d *Desk) checked(t offer, failure *probe.Failure, own string) {
	if failure == nil {
		if d.link.Token != "" {
			d.link.Origin = t.origin
		}
		d.useServer(t.origin, t.pin)
		return
	}
	d.logf("[warn] server not usable: %s (%s)", failure.Reason, failure.Detail)
	silent := failure.Kind == probe.NoAnswer || failure.Kind == probe.NameNotFound
	switch {
	case own != "" && t.pin == "": // the first time: a new server makes its own certificate, and only the person can say that it is this one
		d.offer = offer{t.origin, own}
		d.showStartWith(t.origin, firstText(own), true)
	case own != "":
		d.link = link.Link{} // another certificate than the link's: it must not get the link's token
		d.offer = offer{t.origin, own}
		d.showStartWith(t.origin, changedText(own), true)
	case silent && d.link.Code != "" && d.opts.OnCode != nil: // its page is closed or blocked, but the VPN may work
		code := d.link.Code
		d.link.Code = ""
		d.showStart(t.origin, vpnFirst)
		d.opts.OnCode(code, "")
	case failure.Kind == probe.NoAnswer && (d.link.Token != "" || d.settings.Address == ""): // the first time a closed port is the usual reason
		d.showStart(t.origin, linkSilent)
	case silent && d.settings.Address == "":
		d.showStart(t.origin, failure.Reason)
	default:
		d.serverAway(t.origin, failure.Reason, silent)
	}
}

func (d *Desk) useServer(origin, pin string) {
	if d.settings.Address != origin || d.settings.PinSHA256 != pin {
		previous := d.settings
		if d.settings.Address != origin {
			d.settings.SignedIn = false // signing in was to the other server
		}
		d.settings.Address, d.settings.PinSHA256 = origin, pin
		if err := d.saveSettings(); err != nil {
			d.logf("settings could not be saved: %v", err)
			d.settings = previous
			d.showStart(origin, "The address could not be saved. Try again.")
			return
		}
	}
	d.logf("server reachable")
	if d.opts.OnAddress != nil {
		d.opts.OnAddress(origin, pin)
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
			t := time.NewTimer(retryPause(n))
			select {
			case <-d.done:
				t.Stop()
				return
			case <-t.C:
			}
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
					d.useServer(origin, pin)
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
		if msg.On && d.link.Token != "" { // there is an account now, so the link is used up. Next: this PC's VPN
			code := d.link.Code
			d.link = link.Link{}
			if code != "" && d.opts.OnCode != nil {
				d.opts.OnCode(code, d.settings.Address)
			}
		} else if msg.On && d.typed && d.opts.OnSignedIn != nil {
			d.opts.OnSignedIn(d.settings.Address, d.settings.PinSHA256)
		}
		d.typed = d.typed && !msg.On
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
	if err != nil && raw != "" || origin == d.settings.Address {
		return
	}
	d.settings.Address, d.settings.PinSHA256, d.settings.SignedIn = origin, "", false
	if err := d.saveSettings(); err != nil {
		d.logf("settings could not be saved: %v", err)
		return
	}
	if d.ctrl != nil && d.ctrl.ready && !d.ctrl.closed {
		d.onReady()
	}
}

// Find opens the server at the other end of the VPN when no address is saved yet, so nobody has to type one. The
// VPN's own keys prove who answers there, so its certificate is remembered without a question.
func (d *Desk) Find(host string) {
	if host == "" || d.settings.Address != "" || d.link != (link.Link{}) || d.ctrl == nil || time.Now().Before(d.findAt) {
		return
	}
	origins, err := address.Candidates(host)
	if err != nil {
		return
	}
	d.findAt = time.Now().Add(time.Minute)
	gen := d.probeGen.Load()
	d.goSafe("server in the VPN", func() {
		for _, origin := range origins {
			failure, pin := checkServer(origin, ""), ""
			if failure != nil && failure.Kind == probe.BadCertificate {
				ctx, cancel := context.WithTimeout(context.Background(), probe.Timeout)
				pin = probe.OwnCertificate(ctx, origin)
				cancel()
			}
			if failure != nil && pin == "" {
				continue
			}
			d.post(func() {
				if gen != d.probeGen.Load() || d.ctrl == nil || d.settings.Address != "" {
					return // the person was faster
				}
				d.logf("[info] found the server through the VPN: %s", origin)
				d.useServer(origin, pin)
			})
			return
		}
	}, nil)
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

// PostDesktop sends text (update state, host flag) to the full app page or the start page.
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
	if d.alive.Swap(false) && d.done != nil {
		close(d.done)
	}
	if d.ctrl != nil {
		d.ctrl.Destroy()
		d.ctrl = nil
	}
}
