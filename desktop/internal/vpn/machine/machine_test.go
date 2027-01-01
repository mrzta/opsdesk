package machine

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"wintray/internal/vpn/wire"
)

const (
	serverKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	otherKey  = "AgIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	check     = "10.8.0.1:8090"
	tempAddr  = "10.8.0.9"
	ownAddr   = "10.8.0.2"
)

// world is a PC and a server in memory. Nothing in it is real.
type world struct {
	t          *testing.T
	now        time.Time
	disk       []byte
	saveFails  bool
	upFails    bool
	stopFails  bool
	startFails bool
	silent     bool // the server answers nobody
	confirmed  bool // the server knows the new key
	oldRuns    bool
	manual     bool
	dead       string // endpoint that does not answer
	up         *Profile
	rules      Rules
	refused    bool // Windows takes no rules
	gap        bool // the tunnel stopped while no rule held
	guarded    bool // look for such a gap
	lookups    int
	noName     bool // the server's name is not found
	m          *Machine
	exit       *ExitProfile
	exitDead   bool
	names      map[string]string // in Windows' list
	namesFail  bool
	home       [2]string // the network it is on, and its router
	shared     *ShareProfile
	shareHere  string
	shares     int
	never      string // while it is set, no internet and no name may go through the server
}

// watch looks after every step whether the tunnel to the server could carry the internet or a name. One of the two locks,
// its routes and the firewall, is enough in the middle of a change; the end of every request needs both.
func (w *world) watch(both bool) {
	if w.never == "" || w.up == nil {
		return
	}
	s, r := w.up.Settings, w.rules
	routes := !s.Full() && !s.Inside("192.0.2.1") && len(s.DNS) == 0
	carried := wire.Settings{Allowed: r.Own}
	firewall := r.Only && r.GuardsDNS() && r.Exit && len(r.Own) > 0 && !carried.Full() && !carried.Inside("192.0.2.1")
	free := w.refused || w.m.s.Current == nil // Windows took no rules, or none are wanted: the first connection is only tried
	if !routes && !firewall || both && (!routes || !firewall && !free) {
		w.t.Helper()
		w.t.Fatalf("%s: the internet may go through the server: %+v\n%+v", w.never, s, r)
	}
}

func (w *world) ExitUp(p ExitProfile) error { w.exit = &p; w.watch(false); return nil }
func (w *world) ExitDown()                  { w.exit = nil; w.watch(false) }
func (w *world) ExitStats() (time.Time, uint64, uint64) {
	if w.exit == nil || w.exitDead {
		return time.Time{}, 0, 0
	}
	return w.now, 30, 40
}

func (w *world) Names(n map[string]string) error {
	if w.namesFail {
		return errors.New("in use")
	}
	w.names = n
	return nil
}
func (w *world) Home() (string, string) { return w.home[0], w.home[1] }
func (w *world) ShareUp(s ShareProfile, here string) error {
	w.shared, w.shareHere = &s, here
	w.shares++
	return nil
}
func (w *world) ShareDown() { w.shared = nil }
func (w *world) ShareStats() (time.Time, bool) {
	if w.shared == nil {
		return time.Time{}, false
	}
	return w.now, true
}

func (w *world) Load() (s State, err error) {
	if w.disk != nil {
		err = json.Unmarshal(w.disk, &s)
	}
	return s, err
}

func (w *world) Save(s State) error {
	if w.saveFails {
		return errors.New("disk full")
	}
	w.disk, _ = json.Marshal(s)
	return nil
}

func (w *world) Up(p Profile) error {
	w.gap = w.gap || w.guarded && w.rules.None()
	if w.up = nil; w.upFails {
		return errors.New("no driver")
	}
	w.up = &p
	w.watch(false)
	return nil
}
func (w *world) Down() error { w.up = nil; return nil }

// reaches says whether the running tunnel gets through to the server.
func (w *world) reaches() bool {
	if w.silent || w.up == nil || w.up.Settings.Server.Endpoint == w.dead {
		return false
	}
	addr, _, _ := strings.Cut(w.up.Settings.Addresses[0], "/")
	switch w.up.Private {
	case "new":
		return addr == tempAddr && !w.confirmed || addr == ownAddr && w.confirmed
	case "newer":
		return addr == tempAddr
	}
	return true
}

func (w *world) Stats() (time.Time, uint64, uint64) {
	if w.reaches() {
		return w.now, 10, 20
	}
	return time.Time{}, 0, 0
}
func (w *world) Lookup() error {
	if w.lookups++; w.noName {
		return errors.New("no answer from DNS")
	}
	return nil
}
func (w *world) Answers(from, to string) bool {
	if w.oldRuns && w.up == nil {
		return !w.silent && !w.confirmed && from == ownAddr
	}
	return w.reaches() && to == check && strings.HasPrefix(w.up.Settings.Addresses[0], from+"/")
}
func (w *world) Protect(r Rules) error {
	if w.refused && !r.None() {
		return errors.New("access denied")
	}
	w.rules = r
	w.watch(false)
	return nil
}
func (w *world) NewKey() (string, string, error) { return "new", serverKey, nil }

func (w *world) Find(string) (*OldTunnel, error) {
	if w.oldRuns {
		return &OldTunnel{Service: "WireGuardTunnel$office"}, nil
	}
	return nil, nil
}
func (w *world) Stop(OldTunnel) error {
	if w.stopFails {
		return errors.New("access denied")
	}
	w.oldRuns = false
	return nil
}
func (w *world) Start(OldTunnel) error {
	if w.startFails {
		return errors.New("not now")
	}
	w.oldRuns = true
	return nil
}
func (w *world) Manual(OldTunnel) error { w.manual = true; return nil }

func (w *world) restart() {
	w.up, w.rules = nil, Rules{} // they end with the service
	w.m = &Machine{Engine: w, Official: w, Store: w, Now: func() time.Time { return w.now }, Log: func(f string, a ...any) {
		w.t.Logf(f, a...)
		if strings.Contains(f, "private") {
			w.t.Error("a key was logged")
		}
	}}
	if err := w.m.Start(); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) run(d time.Duration) {
	for end := w.now.Add(d); w.now.Before(end); w.now = w.now.Add(time.Second) {
		w.m.Tick()
		w.watch(true)
	}
}

func (w *world) do(op string, change func(*wire.Request)) wire.Response {
	r := wire.Request{Op: op}
	if change != nil {
		change(&r)
	}
	defer w.watch(true)
	return w.m.Handle(r)
}

func (w *world) must(op string, change func(*wire.Request)) *wire.Status {
	w.t.Helper()
	r := w.do(op, change)
	if r.Error != "" || r.Wider != nil {
		w.t.Fatalf("%s: %q %v", op, r.Error, r.Wider)
	}
	return r.Status
}

func settings(r *wire.Request) {
	r.Settings = &wire.Settings{Addresses: []string{tempAddr + "/32"}, Final: []string{ownAddr + "/32"},
		Allowed: []string{"10.8.0.0/24"}, DNS: []string{"10.8.0.1"}, Check: check,
		Server: wire.Place{Endpoint: "vpn.example.com:51820", PublicKey: serverKey}}
}

func changed(f func(*wire.Settings)) func(*wire.Request) {
	return func(r *wire.Request) {
		settings(r)
		r.Settings.Addresses, r.Settings.Final = r.Settings.Final, nil
		f(r.Settings)
	}
}

func newWorld(t *testing.T, old bool) *world {
	w := &world{t: t, now: time.Unix(1_800_000_000, 0), oldRuns: old}
	w.restart()
	return w
}

func (w *world) begin() {
	w.must(wire.OpNewKey, nil)
	w.must(wire.OpSwitch, settings)
}

// connected is a PC that finished the switch-over.
func connected(t *testing.T) *world {
	w := newWorld(t, true)
	w.begin()
	w.run(3 * time.Second)
	w.confirmed = true
	w.must(wire.OpConfirm, nil)
	w.run(3 * time.Second)
	if s := w.must(wire.OpStatus, nil); s.Phase != Active || !s.Connected || w.oldRuns || !w.manual || !s.OldDone {
		t.Fatalf("not switched over: %+v %+v", s, w)
	}
	if strings.Contains(string(w.disk), tempAddr) {
		t.Fatal("the temporary address was kept")
	}
	return w
}

func (w *world) wantOld(why string) {
	w.t.Helper()
	if s := w.must(wire.OpStatus, nil); s.Phase != Idle || !w.oldRuns || w.manual || w.up != nil {
		w.t.Fatalf("%s: the old tunnel is not back: %+v up=%v old=%v manual=%v", why, s, w.up, w.oldRuns, w.manual)
	}
}

func TestSwitchOver(t *testing.T) {
	t.Run("works, also after a restart", func(t *testing.T) {
		w := connected(t)
		w.restart()
		w.run(3 * time.Second)
		if s := w.must(wire.OpStatus, nil); !s.Connected || w.oldRuns {
			t.Fatalf("%+v", s)
		}
	})
	for name, fail := range map[string]func(*world){
		"old does not stop":    func(w *world) { w.stopFails = true },
		"new does not start":   func(w *world) { w.upFails = true },
		"server does not talk": func(w *world) { w.silent = true },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, true)
			w.begin()
			fail(w)
			w.run(40 * time.Second)
			w.wantOld(name)
		})
	}
	t.Run("nothing can be saved", func(t *testing.T) {
		w := newWorld(t, true)
		w.begin()
		w.saveFails = true
		w.run(5 * time.Second)
		w.wantOld("save")
	})
	t.Run("server refuses", func(t *testing.T) {
		w := newWorld(t, true)
		w.begin()
		w.run(3 * time.Second)
		w.must(wire.OpRefuse, nil)
		w.wantOld("refused")
	})
	t.Run("old does not start again at once", func(t *testing.T) {
		w := newWorld(t, true)
		w.begin()
		w.silent, w.startFails = true, true
		w.run(40 * time.Second)
		if s := w.must(wire.OpStatus, nil); s.Phase != Restoring {
			t.Fatal(s.Phase)
		}
		w.restart() // also over a restart
		w.startFails = false
		w.run(10 * time.Second)
		w.wantOld("late")
	})
	t.Run("forget after switch-over never starts old tunnel", func(t *testing.T) {
		w := connected(t)
		w.must(wire.OpForget, nil)
		if s := w.must(wire.OpStatus, nil); s.Phase != Idle || w.oldRuns || w.up != nil {
			t.Fatalf("revived old tunnel: %+v old=%v up=%v", s, w.oldRuns, w.up)
		}
		// Earlier saved state that still holds Old even when OldDone is false.
		w = connected(t)
		var saved State
		if err := json.Unmarshal(w.disk, &saved); err != nil {
			t.Fatal(err)
		}
		saved.OldDone = false
		w.disk, _ = json.Marshal(saved)
		w.restart()
		w.must(wire.OpForget, nil)
		if s := w.must(wire.OpStatus, nil); s.Phase != Idle || w.oldRuns || w.up != nil {
			t.Fatalf("revived old tunnel from saved state: %+v old=%v up=%v", s, w.oldRuns, w.up)
		}
	})
	t.Run("forget during confirming does not start old tunnel", func(t *testing.T) {
		w := newWorld(t, true)
		w.begin()
		w.run(3 * time.Second)
		if s := w.must(wire.OpStatus, nil); s.Phase != Confirming || w.oldRuns {
			t.Fatalf("unexpected state: %+v old=%v", s, w.oldRuns)
		}
		w.must(wire.OpForget, nil)
		if s := w.must(wire.OpStatus, nil); s.Phase != Idle || w.oldRuns || w.up != nil {
			t.Fatalf("revived old tunnel during confirming: %+v old=%v up=%v", s, w.oldRuns, w.up)
		}
	})
	t.Run("forget before confirmation restores old tunnel", func(t *testing.T) {
		w := newWorld(t, true)
		w.begin()
		w.silent = true
		w.run(5 * time.Second)
		if s := w.must(wire.OpStatus, nil); s.Phase != Testing || w.oldRuns {
			t.Fatalf("unexpected state: %+v old=%v", s, w.oldRuns)
		}
		w.must(wire.OpForget, nil)
		w.wantOld("forget during testing")
	})
}

func TestRestartInEveryState(t *testing.T) {
	t.Run("prepared", func(t *testing.T) {
		w := newWorld(t, true)
		w.begin()
		w.restart()
		w.run(3 * time.Second)
		w.wantOld("prepared")
	})
	t.Run("testing", func(t *testing.T) {
		w := newWorld(t, true)
		w.begin()
		w.silent = true
		w.run(5 * time.Second)
		if w.oldRuns {
			t.Fatal("the test never started")
		}
		w.silent = false
		w.restart()
		w.run(3 * time.Second)
		w.wantOld("testing")
	})
	for _, confirmed := range []bool{true, false} {
		for _, restart := range []bool{true, false} {
			t.Run("confirming", func(t *testing.T) {
				w := newWorld(t, true)
				w.begin()
				w.run(3 * time.Second)
				w.confirmed = confirmed // the server's answer never arrives
				if restart {
					w.restart()
				}
				w.run(4 * time.Minute)
				if !confirmed {
					w.wantOld("not confirmed")
				} else if s := w.must(wire.OpStatus, nil); s.Phase != Active || !s.Connected || w.oldRuns || !w.manual {
					t.Fatalf("%+v old=%v", s, w.oldRuns)
				}
			})
		}
	}
	t.Run("a new PC without an old tunnel", func(t *testing.T) {
		w := newWorld(t, false)
		w.begin()
		w.run(3 * time.Second)
		w.confirmed, w.silent = true, true
		w.run(5 * time.Minute) // no network for a while: it does not give up
		w.silent = false
		w.run(time.Minute)
		if s := w.must(wire.OpStatus, nil); s.Phase != Active || !s.Connected {
			t.Fatalf("%+v", s)
		}
	})
}

func TestEveryday(t *testing.T) {
	t.Run("disconnected stays disconnected", func(t *testing.T) {
		w := connected(t)
		w.must(wire.OpBlock, func(r *wire.Request) { r.On = true })
		w.silent = true
		w.run(time.Second)
		if !w.rules.Only {
			t.Fatal("not blocked when the VPN dropped")
		}
		w.must(wire.OpDown, nil)
		w.run(time.Second)
		if w.up != nil || w.rules.Only {
			t.Fatal("still up or blocked after Disconnect")
		}
		w.restart()
		w.run(5 * time.Second)
		if w.up != nil || w.rules.Only {
			t.Fatal("connected by itself")
		}
		w.silent = false
		w.must(wire.OpUp, nil)
		if w.run(2 * time.Second); w.up == nil || w.rules.Only {
			t.Fatal("not connected again")
		}
	})
	t.Run("a server that refuses this PC is said, and Disconnect frees it", func(t *testing.T) {
		w := connected(t)
		w.silent = true // turned off on the server: no answer at all
		if w.run(2 * time.Minute); w.must(wire.OpStatus, nil).Message != NoNetworks {
			t.Fatalf("not said: %q", w.must(wire.OpStatus, nil).Message)
		}
		w.silent = false
		w.run(3 * time.Second)
		if got := w.must(wire.OpStatus, nil); got.Message != "" || !got.Connected {
			t.Fatalf("still said after it answers again: %+v", got)
		}
		w.silent = true
		w.run(2 * time.Minute)
		w.must(wire.OpDown, nil)
		w.run(2 * time.Minute)
		if got := w.must(wire.OpStatus, nil); w.up != nil || !w.rules.None() || got.Message != "" {
			t.Fatalf("Disconnect did not give the normal internet back: %+v", got)
		}
	})
	t.Run("open questions never trap the person", func(t *testing.T) {
		w := connected(t)
		mtu := func(n int) func(*wire.Request) { return changed(func(s *wire.Settings) { s.MTU = n }) }
		w.must(wire.OpApply, changed(func(s *wire.Settings) { s.Check = "10.8.0.1:1" }))
		if w.run(2 * time.Minute); w.up.Settings.Check != check {
			t.Fatal("settings that only shake hands were kept")
		}
		w.must(wire.OpApply, mtu(1300))
		w.restart() // before the trial is over: not a refusal
		w.must(wire.OpApply, mtu(1300))
		if w.run(3 * time.Second); w.up.Settings.MTU != 1300 {
			t.Fatal("an interrupted trial was taken as a refusal")
		}

		w.must(wire.OpDown, nil)
		w.must(wire.OpApply, mtu(1350))
		w.must(wire.OpApply, mtu(1280))
		w.restart()
		w.must(wire.OpUp, nil)
		if w.run(3 * time.Second); w.up.Settings.MTU != 1280 {
			t.Fatal("settings from while disconnected were lost")
		}

		w.confirmed = false
		w.begin()
		w.run(3 * time.Second)
		w.silent = true // the confirmation is lost
		w.run(2 * time.Minute)
		w.must(wire.OpDown, nil)
		w.restart()
		if w.run(2 * time.Minute); w.up != nil || !w.rules.None() {
			t.Fatal("Disconnect did not hold while the key was in question")
		}
		w.confirmed, w.silent = true, false
		w.must(wire.OpUp, nil)
		w.run(2 * time.Minute)
		if s := w.must(wire.OpStatus, nil); s.Phase != Active || !s.Connected {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("protection", func(t *testing.T) {
		on := func(r *wire.Request) { r.On = true }
		w := connected(t)
		state := func(want wire.Protection) {
			t.Helper()
			got := *w.must(wire.OpStatus, nil).Protection
			if got.Servers = nil; !reflect.DeepEqual(got, want) {
				t.Fatalf("got  %+v\nwant %+v", got, want)
			}
		}
		state(wire.Protection{DNS: true, DNSHeld: true, Partial: true}) // on without being asked for
		w.must(wire.OpBlock, on)
		w.must(wire.OpApply, func(r *wire.Request) {
			changed(func(s *wire.Settings) { s.Allowed = []string{"0.0.0.0/0", "::/0"} })(r)
			r.Widen = true
		})
		w.must(wire.OpExit, nil)
		w.run(3 * time.Second)
		full := wire.Protection{DNS: true, DNSHeld: true, IPv6Held: true, Kill: true, KillHeld: true}
		state(full)

		w.guarded = true // from here on no tunnel may stop without rules
		w.must(wire.OpUp, nil)
		w.must(wire.OpNewKey, nil)
		w.must(wire.OpSwitch, func(r *wire.Request) {
			changed(func(s *wire.Settings) { s.Allowed = []string{"0.0.0.0/0", "::/0"} })(r)
		})
		w.silent = true
		w.run(40 * time.Second) // the new key fails and the one before comes back
		if w.gap {
			t.Fatal("the rules were gone for a moment")
		}
		down := full
		down.Blocking = true
		state(down)
		w.silent = false
		w.run(3 * time.Second)
		state(full)

		w.restart()
		if w.rules.DNS == nil || !w.rules.Only || w.up != nil {
			t.Fatal("after a restart the rules come after the tunnel")
		}
		w.refused = true
		w.run(3 * time.Second)
		if r := w.do(wire.OpBlock, on); !strings.Contains(r.Error, "not in place") {
			t.Fatal("a refusal was not told")
		}
		state(wire.Protection{DNS: true, Kill: true, Problem: "access denied"})
		w.refused = false
		w.run(3 * time.Second)
		state(full)

		w.must(wire.OpDown, nil)
		if !w.rules.None() {
			t.Fatal("Disconnect did not lift the rules")
		}
		state(wire.Protection{DNS: true, Kill: true})
		w.must(wire.OpUp, nil)
		w.must(wire.OpLeaks, nil)
		w.must(wire.OpBlock, nil)
		if w.run(2 * time.Second); !w.rules.same(Rules{Only: true, Home: true, Ranges: []string{"10.8.0.0/24"}}) { // nothing goes past the VPN even so
			t.Fatalf("both switched off: %+v", w.rules)
		}
		w.must(wire.OpLeaks, on)
		// A service that is stopped leaves a person who wants to be connected closed: only Disconnect opens.
		if w.m.Stop(); !w.rules.Only {
			t.Fatalf("stopped while connected: %+v", w.rules)
		}
		w.must(wire.OpDown, nil)
		if w.m.Stop(); !w.rules.None() {
			t.Fatal("rules without the service, after Disconnect")
		}

		// The first switch-over: while the old connection is stopped nothing goes past the VPN, and once it is back or
		// there was none, nothing is held.
		for _, old := range []bool{true, false} {
			w = newWorld(t, old)
			w.must(wire.OpBlock, on)
			w.must(wire.OpNewKey, nil)
			w.must(wire.OpSwitch, func(r *wire.Request) { settings(r); r.Settings.Allowed = []string{"0.0.0.0/0"} })
			w.silent = true
			for range 40 {
				w.run(time.Second)
				if stopped := old && !w.oldRuns; w.rules.Only != stopped || !stopped && !w.rules.None() {
					t.Fatalf("old connection there %v, running %v: %+v", old, w.oldRuns, w.rules)
				}
			}
		}
	})
	t.Run("the server moves", func(t *testing.T) {
		w := connected(t)
		up := w.up
		w.must(wire.OpApply, changed(func(s *wire.Settings) {
			s.Next = &wire.Place{Endpoint: "new.example.com:51820", PublicKey: otherKey}
		}))
		if w.up != up {
			t.Fatal("an announcement restarted the tunnel")
		}
		w.dead = "vpn.example.com:51820"
		w.run(15 * time.Minute)
		if s := w.must(wire.OpStatus, nil); !s.Connected || s.Server != "new.example.com:51820" || w.lookups == 0 {
			t.Fatalf("%+v lookups=%d", s, w.lookups)
		}
		w.dead = "new.example.com:51820" // and the way back
		w.run(15 * time.Minute)
		if s := w.must(wire.OpStatus, nil); !s.Connected || s.Server != "vpn.example.com:51820" {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("settings from the server", func(t *testing.T) {
		w := connected(t)
		for name, f := range map[string]func(*wire.Settings){
			"more traffic": func(s *wire.Settings) { s.Allowed = append(s.Allowed, "0.0.0.0/0") },
			"other DNS":    func(s *wire.Settings) { s.DNS = []string{"192.0.2.53"} },
		} {
			if r := w.do(wire.OpApply, changed(f)); len(r.Wider) != 1 {
				t.Fatalf("%s was not asked about: %+v", name, r)
			}
		}
		if r := w.do(wire.OpApply, changed(func(s *wire.Settings) { s.Server.PublicKey = otherKey })); r.Error == "" {
			t.Fatal("another server key was taken without an announcement")
		}
		w.must(wire.OpApply, changed(func(s *wire.Settings) { s.MTU = 1380 }))
		w.run(3 * time.Second)
		w.must(wire.OpApply, func(r *wire.Request) {
			changed(func(s *wire.Settings) { s.Allowed = []string{"0.0.0.0/0"} })(r)
			r.Widen = true
		})
		w.must(wire.OpExit, nil)
		w.run(3 * time.Second)
		w.dead = "wrong.example.com:1"
		// Less traffic would go past the VPN: that needs a yes as well.
		less := changed(func(*wire.Settings) {})
		if r := w.do(wire.OpApply, less); len(r.Wider) != 1 || r.Wider[0] != wire.Less+"0.0.0.0/0" || !w.up.Settings.Full() || !w.rules.Only {
			t.Fatalf("less traffic was not asked about: %+v, rules %+v", r, w.rules)
		}
		w.must(wire.OpNewKey, nil)
		if r := w.do(wire.OpSwitch, func(r *wire.Request) { settings(r) }); len(r.Wider) != 1 {
			t.Fatalf("less traffic with a new key was not asked about: %+v", r)
		}
		bad := changed(func(s *wire.Settings) { s.Server.Endpoint, s.Allowed = w.dead, []string{"0.0.0.0/0"} })
		w.must(wire.OpApply, bad)
		w.run(2 * time.Minute)
		if s := w.must(wire.OpStatus, nil); !s.Connected || s.Server != "vpn.example.com:51820" {
			t.Fatalf("settings that do not work were kept: %+v", s)
		}
		w.must(wire.OpApply, bad) // and are not tried again and again
		if w.up.Settings.Server.Endpoint == w.dead {
			t.Fatal("tried the refused settings again")
		}
		w.must(wire.OpApply, func(r *wire.Request) { less(r); r.Widen = true })
		if w.up.Settings.Full() || w.rules.Only {
			t.Fatalf("the yes was not taken: %+v", w.rules)
		}
	})
	t.Run("import", func(t *testing.T) {
		in := func(r *wire.Request) {
			changed(func(*wire.Settings) {})(r)
			r.PrivateKey = otherKey
		}
		if r := newWorld(t, true).do(wire.OpImport, in); r.Error == "" {
			t.Fatal("one key in two tunnels")
		}
		w := newWorld(t, false)
		w.must(wire.OpImport, in)
		w.run(3 * time.Second)
		w.begin() // its own key replaces the imported one
		w.silent = true
		w.run(40 * time.Second)
		w.silent = false
		w.run(3 * time.Second)
		if s := w.must(wire.OpStatus, nil); !s.Connected || !s.Imported || w.up.Private != otherKey {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("import replaces the VPN that is here", func(t *testing.T) {
		const newServer = "new.example.com:51820"
		in := func(replace bool) func(*wire.Request) {
			return func(r *wire.Request) {
				changed(func(s *wire.Settings) { s.Server = wire.Place{Endpoint: newServer, PublicKey: otherKey} })(r)
				r.PrivateKey, r.Replace = otherKey, replace
			}
		}
		w := connected(t)
		w.must(wire.OpBlock, func(r *wire.Request) { r.On = true })
		w.must(wire.OpLeaks, nil) // switched off
		before := string(w.disk)
		if r := w.do(wire.OpImport, in(false)); r.Error == "" || string(w.disk) != before {
			t.Fatal("replaced without a yes")
		}
		w.saveFails = true
		if r := w.do(wire.OpImport, in(true)); r.Error == "" || w.up == nil || w.up.Private != "new" || w.m.s.Current.Private != "new" {
			t.Fatal("the old VPN is gone although the new one could not be saved")
		}
		w.saveFails = false
		w.guarded = true
		s := w.must(wire.OpImport, in(true))
		if w.up.Private != otherKey || s.Server != newServer || !s.Imported || !s.Block || !w.m.s.LeaksAllowed || w.gap {
			t.Fatalf("%+v, gap %v", s, w.gap)
		}
		if w.run(3 * time.Second); strings.Contains(string(w.disk), `"private":"new"`) {
			t.Fatal("the old key is still there although the new server answered")
		}
		w.restart()
		w.run(3 * time.Second)
		if s := w.must(wire.OpStatus, nil); !s.Connected || s.Server != newServer {
			t.Fatalf("after a restart: %+v", s)
		}
	})
	t.Run("import waits while a key is being changed", func(t *testing.T) {
		w := connected(t)
		w.begin()
		if r := w.do(wire.OpImport, func(r *wire.Request) {
			changed(func(*wire.Settings) {})(r)
			r.PrivateKey, r.Replace = otherKey, true
		}); r.Error != errBusy.Error() {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("no key in an answer", func(t *testing.T) {
		w := connected(t)
		data, _ := json.Marshal(w.do(wire.OpStatus, nil))
		if strings.Contains(string(data), `"new"`) || !strings.Contains(string(w.disk), `"private":"new"`) {
			t.Fatal(string(data))
		}
		if r := w.do("run", nil); r.Error == "" {
			t.Fatal("unknown operation accepted")
		}
	})
	t.Run("legacy state without agreed migrates on start", func(t *testing.T) {
		w := connected(t)
		var st State
		if err := json.Unmarshal(w.disk, &st); err != nil {
			t.Fatal(err)
		}
		st.Agreed = nil
		var err error
		if w.disk, err = json.Marshal(st); err != nil {
			t.Fatal(err)
		}
		w.restart()
		r := w.do(wire.OpApply, func(req *wire.Request) {
			s := st.Current.Settings
			s.MTU = 1380
			req.Settings = &s
		})
		if r.Error != "" {
			t.Fatalf("OpApply after legacy start failed: %s", r.Error)
		}
	})
}
