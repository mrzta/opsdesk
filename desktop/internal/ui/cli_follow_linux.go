//go:build linux

package ui

import (
	"context"
	"os/signal"
	"time"

	"golang.org/x/sys/unix"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

// What the window does while it is open, for a PC without one: it keeps asking the server about this PC, inside the VPN, and tells the service
// where the internet goes out, which networks are behind the server and what the other devices are called. The system runs it beside the
// service, as root (opsdesk-vpn follow). It decides nothing new: the rules are those of the window (extra.go, share.go, exitwork.go).

const followEvery = 10 * time.Second // as core does for a window

type follower struct {
	c         *cli
	settings  core.Settings
	server    deviceServer
	status    *core.Status
	live      bool // the server just answered
	looked    time.Time
	exitTimes exitTimes // when it tries its exit node again
	shareNext time.Time // not again before, for the network that this PC shares
	peersNext time.Time
	tellNext  time.Time
	last      string
}

// follow runs until the system stops it.
func (c *cli) follow() error {
	if err := c.needRoot(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), unix.SIGTERM, unix.SIGINT)
	defer stop()
	f := &follower{c: c}
	logApp("following the server, version %s", core.Version)
	for {
		rest := 3 * time.Second
		if vpn := f.step(time.Now()); vpn != nil && vpn.Want && !vpn.Connected {
			rest = time.Second
		}
		select {
		case <-ctx.Done():
			f.drop()
			return nil
		case <-time.After(rest):
		}
	}
}

// log says a state once, not every few seconds.
func (f *follower) log(text string) {
	if text != f.last && text != "" {
		logApp("%s", text)
	}
	f.last = text
}

func (f *follower) drop() {
	if f.server != nil {
		f.server.CloseIdleConnections()
		f.server = nil
	}
}

// step looks once and does what there is to do.
func (f *follower) step(now time.Time) *wire.Status {
	out, err := f.c.ask(wire.Request{Op: wire.OpStatus})
	if err != nil {
		f.log("[warn] " + err.Error())
		return nil
	}
	vpn := out.Status
	if s, err := core.LoadSettings(); err == nil && (s.Address != f.settings.Address || !samePin(s.PinSHA256, f.settings.PinSHA256)) {
		f.drop() // another server, or none any more
		*f = follower{c: f.c, settings: s, last: f.last}
	}
	if f.settings.Address == "" || !vpn.There() {
		f.live = false
		return vpn
	}
	if reach := vpn.Want && vpn.Here != "" && vpn.Handshake != 0; !reach {
		f.live = false
	} else if now.Sub(f.looked) >= followEvery {
		f.look(now)
	}
	f.tendExit(now, vpn)
	f.tendNames(now, vpn)
	f.tendShare(now, vpn)
	f.tendPeers(now, vpn)
	return vpn
}

func (f *follower) look(now time.Time) {
	f.looked = now
	ctx, cancel := context.WithTimeout(context.Background(), followEvery)
	defer cancel()
	var err error
	if f.server == nil {
		f.server, err = f.c.server(ctx, f.settings)
	}
	var st *core.Status
	if err == nil {
		st, err = f.server.Check(ctx)
	}
	if err != nil {
		f.live = false
		f.drop()
		f.log("[warn] server: " + err.Error())
		return
	}
	f.live, f.status = true, st
	f.log("the server answers")
}

// tendExit is the window's: it makes this PC's own connection to its exit node when there should be one, and finds out where the internet
// goes when the service does not know. It waits longer after each try.
func (f *follower) tendExit(now time.Time, vpn *wire.Status) {
	exit := exitToMake(f.status, f.live, vpn)
	if try, _ := f.exitTimes.due(exit, vpn, false, now); !try {
		return
	}
	free, ok := f.c.lock(false)
	if !ok { // somebody types a command for it right now: look again after that
		f.looked = time.Time{}
		return
	}
	defer free()
	f.exitTimes.tried(exit, now)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	var err error
	if work := f.c.exitWork(f.settings); exit == "" {
		exit, _, err = work.find(ctx)
	} else {
		_, err = work.connect(ctx, exit)
	}
	if err != nil {
		logApp("[error] exit: not changed: %v", err)
		return
	}
	if exit == "" {
		logApp("the internet goes out through the server")
	} else {
		logApp("the internet goes straight to %s", exit)
	}
	if f.status != nil { // until the server says it itself
		st := *f.status
		st.Me.Exit = ""
		f.status = &st
	}
	f.looked = time.Time{}
}

// tendNames brings the names of the other devices, and the networks behind the server, to the service.
func (f *follower) tendNames(now time.Time, vpn *wire.Status) {
	names, ending, other := newNames(f.status, f.live, vpn)
	networks := newNetworks(f.status, f.live, vpn)
	if !other && networks == nil || now.Before(f.tellNext) {
		return
	}
	var ways []string
	if other {
		ways = newWays(f.status, vpn)
	}
	f.tellNext = now.Add(10 * time.Second)
	var err error
	if networks != nil {
		_, err = f.c.ask(wire.Request{Op: wire.OpNetworks, Networks: networks})
	}
	if other && err == nil {
		_, err = f.c.ask(wire.Request{Op: wire.OpNames, Names: names, Ending: ending, Ways: ways})
	}
	if err != nil {
		f.tellNext = now.Add(time.Minute)
		logApp("[warn] names: %v", err)
	}
}

// tendShare brings the server's answer about the network that this PC shares to the service, and to the server what it has missed:
// the window's rule (share.go).
func (f *follower) tendShare(now time.Time, vpn *wire.Status) {
	if !f.live || f.status == nil || f.server == nil || now.Before(f.shareNext) {
		return
	}
	step := nextShareStep(f.status.Me.LAN, vpn)
	if step == (shareStep{}) {
		return
	}
	f.shareNext = now.Add(10 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var err error
	if step.Offer {
		var lan *core.LAN
		if lan, err = f.server.ShareLAN(ctx, step.Net, step.Key, step.Exit); lan != nil {
			st := *f.status // until the server says it itself
			st.Me.LAN = lan
			f.status, f.shareNext = &st, time.Time{}
		}
	} else if _, err = f.c.ask(wire.Request{Op: wire.OpShare, On: true, Link: step.Link}); err == nil {
		logApp("the shared network: the server's answer is with the VPN")
	}
	if err != nil {
		f.shareNext = now.Add(time.Minute)
		logApp("[warn] shared network: %v", err)
	}
}

// tendPeers is the window's: this PC reaches its other devices without the server in between where that works (share.go).
func (f *follower) tendPeers(now time.Time, vpn *wire.Status) {
	step := nextPeersStep(f.status, f.live, vpn)
	if step == (peersStep{}) || f.server == nil || now.Before(f.peersNext) {
		return
	}
	f.peersNext = now.Add(10 * time.Second)
	var err error
	if step.Say {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err = f.server.WantDirect(ctx, step.On, vpn.Local); err == nil {
			f.status = saidPeers(f.status, step.On, vpn.Local)
		}
	}
	if step.Tell && err == nil {
		_, err = f.c.ask(wire.Request{Op: wire.OpPeers, Peers: f.status.Me.Peers})
	}
	if err != nil {
		f.peersNext = now.Add(time.Minute)
		logApp("[warn] other devices without the server: %v", err)
	}
}
