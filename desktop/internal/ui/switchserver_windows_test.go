package ui

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"wintray/internal/core"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

// servers is the tunnel of a PC in memory. Only the servers in alive answer.
type servers struct {
	machine.Engine
	now   time.Time
	alive map[string]bool
	up    string // "" while no tunnel runs
	saved machine.State
}

func (s *servers) Up(p machine.Profile) error {
	s.up = p.Settings.Server.Endpoint
	return nil
}
func (s *servers) Down() error { s.up = ""; return nil }
func (s *servers) Stats() (at time.Time, rx, tx uint64) {
	if s.alive[s.up] {
		at = s.now
	}
	return at, 0, 0
}
func (s *servers) Lookup() error                           { return nil }
func (s *servers) Protect(machine.Rules) error             { return nil }
func (s *servers) ExitDown()                               {}
func (s *servers) ExitStats() (time.Time, uint64, uint64)  { return time.Time{}, 0, 0 }
func (s *servers) Load() (machine.State, error)            { return s.saved, nil }
func (s *servers) Save(st machine.State) error             { s.saved = st; return nil }
func (s *servers) Find(string) (*machine.OldTunnel, error) { return nil, nil }
func (s *servers) Stop(machine.OldTunnel) error            { return nil }
func (s *servers) Start(machine.OldTunnel) error           { return nil }
func (s *servers) Manual(machine.OldTunnel) error          { return nil }
func (s *servers) file(endpoint string) (r wire.Request) {
	key := strings.Repeat("A", 42) + "E="
	return wire.Request{Op: wire.OpImport, PrivateKey: key, Settings: &wire.Settings{Addresses: []string{"10.8.0.2/32"},
		Allowed: []string{"10.8.0.0/24"}, DNS: []string{"10.8.0.1"}, Server: wire.Place{Endpoint: endpoint, PublicKey: key}}}
}

// One day the old server is dead, and the person chooses the file of a new one: the window and the service together.
func TestFromADeadServerToANewOne(t *testing.T) {
	const old, fresh = "192.0.2.1:51820", "192.0.2.2:51820"
	for _, on := range []bool{true, false} {
		pc := &servers{now: time.Unix(1_800_000_000, 0), alive: map[string]bool{old: true}}
		m := &machine.Machine{Engine: pc, Official: pc, Store: pc, Now: func() time.Time { return pc.now }, Log: t.Logf}
		if err := m.Start(); err != nil {
			t.Fatal(err)
		}
		ask := func(r wire.Request) (wire.Response, error) {
			out := m.Handle(r)
			if out.Error != "" {
				return out, errors.New(out.Error)
			}
			return out, nil
		}
		wait := func() { m.Tick(); pc.now = pc.now.Add(time.Second) }
		do := func(endpoint string, replace bool) vpnResult {
			r := pc.file(endpoint)
			r.Replace = replace
			return bring(ask, r, func() {}, wait)
		}
		if res := do(old, false); res.err != nil {
			t.Fatal(res.err)
		}
		wait()
		if !on {
			_, _ = ask(wire.Request{Op: wire.OpDown})
		}
		pc.alive[old] = false
		for range 600 {
			wait()
		}
		was := pc.up
		if res := do(fresh, false); !errors.Is(res.err, errReplace) || pc.up != was {
			t.Fatalf("on %v: not asked first: %v", on, res.err)
		}
		// The new one does not answer either: the PC keeps what it had, as it was.
		if res := do(fresh, true); res.err == nil || res.old != oldKept || pc.up != was {
			t.Fatalf("on %v: %+v, tunnel to %q", on, res, pc.up)
		}
		if st := m.Handle(wire.Request{Op: wire.OpStatus}).Status; st.Server != old || st.Want != on || pc.saved.Before != nil {
			t.Fatalf("on %v: the old one is not as it was: %+v", on, st)
		}
		// It does: nothing of the old one is left.
		pc.alive[fresh] = true
		res := do(fresh, true)
		wait()
		if res.err != nil || res.status.Server != fresh || pc.up != fresh || pc.saved.Before != nil {
			t.Fatalf("on %v: %+v, tunnel to %q", on, res, pc.up)
		}
	}
}

// The sign-in for a server that was only there in the VPN before goes; one that answers, or that the new VPN names, stays.
func TestTheServerOfTheVPNBeforeIsGone(t *testing.T) {
	here, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	s := &wire.Settings{DNS: []string{"10.8.0.1"}, Check: "10.8.0.1"}
	for _, stays := range []string{"", "https://10.8.0.1:8090", "https://vpn.example.com:8090", "https://192.0.2.1:8090", "https://" + here.Addr().String()} {
		if gone(stays, s) {
			t.Errorf("%q is forgotten", stays)
		}
	}
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	vault := memoryVault{"https://10.9.0.1:8090": "token"}
	state := &appState{vault: vault, settings: core.Settings{Address: "https://10.9.0.1:8090", PinSHA256: "x", NoStartup: true}}
	syncDeskAddress(state, state.settings.Address)
	if err := saveServer(state, core.Settings{}, true); err != nil || len(vault) != 0 || state.settings != (core.Settings{NoStartup: true}) {
		t.Fatalf("the old server is still known: %v %v %+v", err, vault, state.settings)
	}
	if hasToken(state) {
		t.Error("still signed in")
	}
}
