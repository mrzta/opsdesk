package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

// exitPC is a PC with the real service logic, and the server it asks.
type exitPC struct {
	*fakePC
	t      *testing.T
	status *core.Status
	err    error
	no     error // of the provider
	asked  int
}

func (p *exitPC) CloseIdleConnections() {}
func (p *exitPC) Check(context.Context) (*core.Status, error) {
	if st := p.now(); !st.OnHold() {
		p.t.Error("the internet was open while the server was asked where it goes")
	}
	return p.status, p.err
}

func (p *exitPC) DirectExit(_ context.Context, exit, key string) (*wire.Exit, string, error) {
	if p.asked++; key != testKey(8) {
		p.t.Error("asked without the key that was made for it")
	}
	if st := p.now(); st.Connected && st.Exit == "" || !st.Connected && !st.OnHold() {
		p.t.Errorf("the internet was open through the server while %s was made: %+v", exit, st)
	}
	if p.no != nil {
		return nil, "", p.no
	}
	return &wire.Exit{Name: exit, PublicKey: testKey(9), Endpoint: "203.0.113.9:1337", Address: "10.20.30.41",
		DNS: []string{"10.0.0.243"}, Networks: []string{"10.8.0.0/24"}}, "", nil
}

func (p *exitPC) now() *wire.Status { return p.fakePC.m.Handle(wire.Request{Op: wire.OpStatus}).Status }

func (p *exitPC) request(r wire.Request) (wire.Response, error) {
	out := p.fakePC.m.Handle(r)
	if out.Error != "" {
		return out, errors.New(out.Error)
	}
	return out, nil
}

// answered is what a server that answers with this status means to the app.
func answered(t *testing.T, status int) error {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer s.Close()
	sum := sha256.Sum256(s.Certificate().Raw)
	c, err := core.NewDevice(core.Settings{Address: s.URL, PinSHA256: hex.EncodeToString(sum[:])}, func(context.Context) string { return "127.0.0.1" })
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Check(context.Background()); err == nil {
		t.Fatalf("%d is an answer", status)
	}
	return err
}

func TestTheServerIsAskedOnlyWhileEverythingIsHeld(t *testing.T) {
	me := func(exit, before string) *core.Status {
		return &core.Status{Me: core.Me{Device: "pc", CanSetExit: true, Exit: exit, DirectExit: before, Direct: []string{"PIA", "PIA-Paris"}}}
	}
	ctx := context.Background()
	fresh := func() (*exitPC, exitWork) {
		p := &exitPC{fakePC: newFakePC(false), t: t}
		if _, err := p.request(wire.Request{Op: wire.OpImport, Settings: homeSettings("0.0.0.0/0"), PrivateKey: testKey(5)}); err != nil {
			t.Fatal(err)
		}
		p.fakePC.now = p.fakePC.now.Add(time.Second)
		p.fakePC.m.Tick()
		return p, exitWork{ask: p.request, server: func(context.Context) (exitServer, error) { return p, nil },
			held: func(st *wire.Status) {
				if !st.OnHold() {
					t.Errorf("shown as open while it is held: %+v", st)
				}
			}}
	}
	for name, c := range map[string]struct {
		status        *core.Status
		err, no       error
		exit          string // that the service has at the end
		waits, failed bool
	}{
		"through the server":   {status: me("", "")},
		"an exit only it has":  {status: me("office", "")},
		"one for this PC":      {status: me("PIA", ""), exit: "PIA"},
		"the one from before":  {status: me("", "PIA-Paris"), exit: "PIA-Paris"},
		"no answer":            {err: errors.New("timeout"), waits: true, failed: true},
		"an old server":        {err: answered(t, http.StatusNotFound), waits: true, failed: true},
		"something else there": {err: answered(t, http.StatusUnauthorized), waits: true, failed: true},
		"the provider says no": {status: me("PIA", ""), no: errors.New("refused"), exit: "PIA", failed: true},
	} {
		p, work := fresh()
		p.status, p.err, p.no = c.status, c.err, c.no
		exit, _, err := work.find(ctx)
		st := p.now()
		if (err != nil) != c.failed || err == nil && exit != c.exit || st.Exit != c.exit || st.Waiting != c.waits || (c.exit != "" || c.waits) != st.OnHold() {
			t.Errorf("%s: %q, %v, %+v", name, exit, err, st)
		}
		if core.OldServer(c.err) && !strings.Contains(err.Error(), "go out through your server") {
			t.Errorf("%s: the way out is not said: %v", name, err)
		}
	}
	// On "Your server", or with nothing chosen yet, an exit node that was chosen on the server's page is taken over by itself.
	// One that this PC goes to straight already stays.
	vpn := &wire.Status{Phase: "active", Want: true, Connected: true}
	if got := exitToMake(me("", "PIA-Paris"), true, vpn); got != "PIA-Paris" {
		t.Errorf("chosen on the page: %q", got)
	}
	if vpn.Exit = "PIA"; exitToMake(me("", "PIA-Paris"), true, vpn) != "" {
		t.Error("the PC's own exit node is given up")
	}

	// From "your server" to an exit node: closed before the server hears of it, and still when it fails.
	p, work := fresh()
	if _, err := p.request(wire.Request{Op: wire.OpExit}); err != nil || !p.now().Connected {
		t.Fatal("not out through the server", err)
	}
	p.no = errors.New("refused")
	if _, err := work.connect(ctx, "PIA"); err == nil || p.asked != 1 || !p.now().OnHold() || p.now().Exit != "PIA" {
		t.Fatalf("%v, asked %d times: %+v", err, p.asked, p.now())
	}
}

// It waits longer after each try, and starts anew when there is nothing left to do.
func TestWhenTheExitIsTriedAgain(t *testing.T) {
	var e exitTimes
	now, vpn := time.Unix(1000, 0), &wire.Status{}
	if try, settled := e.due("", nil, false, now); try || settled {
		t.Error("without the service nothing is known")
	}
	if try, settled := e.due("", vpn, false, now); try || !settled {
		t.Error("nothing to do, and nothing on hold")
	}
	if try, _ := e.due("pia", vpn, true, now); try {
		t.Error("tried while another change runs")
	}
	for _, wait := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
		if try, _ := e.due("pia", vpn, false, now); !try {
			t.Fatalf("not tried at %v", now)
		}
		if e.tried("pia", now); e.wait != wait {
			t.Fatalf("waits %v, not %v", e.wait, wait)
		}
		if try, _ := e.due("pia", vpn, false, now.Add(wait-time.Second)); try {
			t.Fatalf("tried before %v were over", wait)
		}
		now = now.Add(wait)
	}
	if e.due("", vpn, false, now); e.wait != 0 || !e.next.IsZero() {
		t.Errorf("did not start anew: %+v", e)
	}
}
