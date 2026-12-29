package ui

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

// noNetwork is a PC that shares nothing.
type noNetwork struct{}

func (noNetwork) Home() (string, string)                     { return "", "" }
func (noNetwork) ShareUp(machine.ShareProfile, string) error { return nil }
func (noNetwork) ShareDown()                                 {}
func (noNetwork) Names(map[string]string) error              { return nil }
func (noNetwork) ShareStats() (time.Time, bool)              { return time.Time{}, false }

// fakePC is the real service logic on a made-up PC: a tunnel, the WireGuard app and a clock.
type fakePC struct {
	noNetwork
	m       machine.Machine
	state   machine.State
	now     time.Time
	works   bool // the server answers through the new tunnel
	oldRuns bool
	hasOld  bool
	ops     []string
}

func (f *fakePC) Up(machine.Profile) error { return nil }
func (f *fakePC) Down() error              { return nil }
func (f *fakePC) Lookup() error            { return nil }
func (f *fakePC) Stats() (time.Time, uint64, uint64) {
	if f.works {
		return f.now, 1, 1
	}
	return time.Time{}, 0, 0
}
func (f *fakePC) Answers(string, string) bool     { return f.works }
func (f *fakePC) Protect(machine.Rules) error     { return nil }
func (f *fakePC) NewKey() (string, string, error) { return testKey(7), testKey(8), nil }
func (f *fakePC) Load() (machine.State, error)    { return f.state, nil }
func (f *fakePC) Save(s machine.State) error      { f.state = s; return nil }
func (f *fakePC) Stop(machine.OldTunnel) error    { f.oldRuns = false; return nil }
func (f *fakePC) Start(machine.OldTunnel) error   { f.oldRuns = true; return nil }
func (f *fakePC) Manual(machine.OldTunnel) error  { return nil }
func (f *fakePC) Find(string) (*machine.OldTunnel, error) {
	if f.hasOld {
		return &machine.OldTunnel{Service: "old"}, nil
	}
	return nil, nil
}

func (f *fakePC) ask(r wire.Request) (wire.Response, error) {
	if r.Op == wire.OpStatus {
		f.now = f.now.Add(5 * time.Second)
		f.m.Tick()
	} else {
		f.ops = append(f.ops, r.Op)
	}
	return f.m.Handle(r), nil
}

func newFakePC(hasOld bool) *fakePC {
	f := &fakePC{works: true, hasOld: hasOld, oldRuns: hasOld, now: time.Unix(1_800_000_000, 0)}
	f.m = machine.Machine{Engine: f, Official: f, Store: f, Now: func() time.Time { return f.now }, Log: func(string, ...any) {}}
	_ = f.m.Start()
	return f
}

func testKey(n byte) string {
	raw := make([]byte, 32)
	raw[0] = n
	return base64.StdEncoding.EncodeToString(raw)
}

func homeSettings(allowed ...string) *wire.Settings {
	return &wire.Settings{Addresses: []string{"10.8.0.9/32"}, Allowed: append([]string{"10.8.0.0/24"}, allowed...),
		Server: wire.Place{Endpoint: "vpn.example.com:51820", PublicKey: testKey(1)}, Check: "10.8.0.1:8090"}
}

func TestTakeover(t *testing.T) {
	type try struct {
		pc       *fakePC
		j        *vpnJob
		steps    []stepID
		asked    []askKind
		yes      bool
		cancel   context.CancelFunc
		confirms int
	}
	lost := errors.New("timeout")
	for name, c := range map[string]struct {
		old   bool
		set   func(*try)
		want  string // in the error; "" for success
		state oldState
		asked []askKind
		runs  bool // the old tunnel runs at the end
	}{
		"works":     {old: true, set: func(*try) {}},
		"no answer": {old: true, set: func(x *try) { x.pc.works = false }, want: "did not answer through the new connection.", state: oldBack, runs: true},
		"no answer, old one silent": {old: true, set: func(x *try) {
			x.pc.works = false
			x.j.reach = func(context.Context) error { return lost }
		}, want: "did not answer", state: oldSilent, runs: true},
		"permission refused": {old: true, set: func(x *try) { x.j.ensure = func() error { return errors.New("no permission") } }, want: "no permission", runs: true},
		"wider than shown, no": {old: true, set: func(x *try) {
			x.j.prepare = func(context.Context, string) (*core.VPNReply, error) {
				return &core.VPNReply{Settings: *homeSettings("0.0.0.0/0")}, nil
			}
		}, want: "did not allow", asked: []askKind{askWider}, runs: true},
		"wider than shown, yes": {old: true, set: func(x *try) {
			x.yes = true
			x.j.prepare = func(context.Context, string) (*core.VPNReply, error) {
				return &core.VPNReply{Settings: *homeSettings("0.0.0.0/0")}, nil
			}
		}, asked: []askKind{askWider}},
		"the answer came too late": {old: true, set: func(x *try) {
			x.yes, x.j.agreed, x.j.answer = true, nil, time.Nanosecond
			orig := x.j.question
			x.j.question = func(ctx context.Context, k askKind, s *wire.Settings, wider []string) bool {
				time.Sleep(25 * time.Millisecond)
				return orig(ctx, k, s, wider)
			}
		}, want: "open for too long", asked: []askKind{askRoute}, runs: true},
		"new PC":          {set: func(x *try) { x.yes, x.j.agreed, x.j.reach = true, nil, nil }, asked: []askKind{askRoute}},
		"new PC, says no": {set: func(x *try) { x.j.agreed, x.j.reach = nil, nil }, want: "did not allow", asked: []askKind{askRoute}},
		"new PC, no answer": {set: func(x *try) {
			x.yes, x.j.agreed, x.j.reach, x.pc.works = true, nil, nil, false
		}, want: "did not answer", state: oldNone, asked: []askKind{askRoute}},
		"cancelled during the test": {old: true, set: func(x *try) {
			x.pc.works = false
			x.j.replacing = func() { x.cancel() }
		}, want: "cancelled", state: oldBack, runs: true},
		"server says no": {old: true, set: func(x *try) {
			x.j.confirm = func(context.Context, *core.VPNReply, string) error { return &core.VPNError{Text: "Not this key."} }
		}, want: "Not this key.", state: oldBack, runs: true},
		// The server may have taken the key: going back to the old one could lock the PC out.
		"cancelled while the confirmation is under way": {old: true, set: func(x *try) {
			x.j.confirm = func(ctx context.Context, _ *core.VPNReply, _ string) error {
				if x.cancel(); ctx.Err() != nil {
					return ctx.Err()
				}
				if x.confirms++; x.confirms == 1 {
					return lost
				}
				return nil
			}
		}},
	} {
		x := &try{pc: newFakePC(c.old)}
		ctx, cancel := context.WithCancel(context.Background())
		x.cancel = cancel
		x.j = &vpnJob{ask: x.pc.ask, ensure: func() error { return nil }, agreed: homeSettings(),
			prepare: func(context.Context, string) (*core.VPNReply, error) {
				return &core.VPNReply{Settings: *homeSettings()}, nil
			},
			confirm: func(context.Context, *core.VPNReply, string) error { return nil },
			reach: func(context.Context) error {
				if x.pc.oldRuns {
					return nil
				}
				return lost
			},
			step: func(s stepID) { x.steps = append(x.steps, s) },
			question: func(_ context.Context, k askKind, _ *wire.Settings, _ []string) bool {
				x.asked = append(x.asked, k)
				return x.yes
			},
			pause: time.Millisecond, back: 5 * time.Millisecond}
		c.set(x)
		r := x.j.run(ctx)
		cancel()
		if c.want == "" && (r.err != nil || x.pc.state.Phase != "active" || r.status == nil || (r.status.Old != "") != c.old || r.status.OldDone != c.old) ||
			c.want != "" && (r.err == nil || !strings.Contains(r.err.Error(), c.want) || strings.Contains(r.err.Error(), "comes back") || x.pc.state.Phase != "idle") {
			t.Errorf("%s: %+v, service %q", name, r, x.pc.state.Phase)
		}
		if r.old != c.state || !slices.Equal(x.asked, c.asked) || x.pc.oldRuns != c.runs {
			t.Errorf("%s: old %v, asked %v, old tunnel runs: %v", name, r.old, x.asked, x.pc.oldRuns)
		}
		if name == "works" && !slices.Equal(x.steps, []stepID{stepInstalled, stepKey, stepTested, stepOld}) {
			t.Errorf("steps %v", x.steps)
		}
	}

	// No answer to the first request is "not connected", not a failure.
	pc := newFakePC(true)
	j := &vpnJob{ask: pc.ask, ensure: func() error { return nil }, step: func(stepID) {},
		prepare: func(context.Context, string) (*core.VPNReply, error) { return nil, lost }}
	if r := j.run(context.Background()); !r.offline || r.old != oldUntouched {
		t.Errorf("offline: %+v", r)
	}
}

type fakeLooker struct {
	status *core.Status
	err    error
	vpn    error
}

func (f fakeLooker) Check(context.Context) (*core.Status, error) { return f.status, f.err }
func (f fakeLooker) VPNSettings(context.Context) (*core.VPNReply, error) {
	return &core.VPNReply{Settings: *homeSettings()}, f.vpn
}

func TestSetupWindow(t *testing.T) {
	may := &core.Status{Me: core.Me{Scope: "manage"}}
	// The token is only mentioned when the server refused it or it may do too little.
	for name, c := range map[string]struct {
		f     fakeLooker
		page  setupPage
		token bool
		says  string
	}{
		"offline":       {fakeLooker{err: errors.New("no route")}, pageOffline, false, "not connected"},
		"offline later": {fakeLooker{status: may, vpn: errors.New("cut off")}, pageOffline, false, "goes on by itself"},
		"not through the VPN": {fakeLooker{status: may, vpn: &core.VPNError{Text: "This token cannot manage a PC.", Status: 403}}, pageOffline, false,
			"not through its VPN"},
		"refused":   {fakeLooker{err: core.ErrRefused}, pageInput, true, "no longer accepts"},
		"only look": {fakeLooker{status: &core.Status{Me: core.Me{Scope: "look"}}}, pageInput, true, "may not manage"},
		"server no": {fakeLooker{status: may, vpn: &core.VPNError{Text: "Laptop is switched off", Status: 409}}, pageFailed, false, "Laptop is switched off."},
		"cert":      {fakeLooker{err: &core.CertError{SHA256: strings.Repeat("AB:", 31) + "AB"}}, pageAsk, false, "AB\n"},
		"fine":      {fakeLooker{status: may}, pageReady, false, "Windows asks once"},
	} {
		m := setupModel{}
		m.Look()
		act := m.Looked(lookAt(context.Background(), c.f))
		v := m.View()
		all := strings.Join([]string{v.Heading, v.Problem, v.Text}, " ")
		if m.Page != c.page || act != actNone || !strings.Contains(all, c.says) || c.page != pageInput && strings.Contains(all, "token") != c.token {
			t.Errorf("%s: page %d, action %d: %s", name, m.Page, act, all)
		}
	}

	// Offline first, then one yes, and offline again halfway: it goes on without a second yes.
	m := setupModel{Auto: true}
	m.Look()
	m.Looked(look{kind: lookOffline})
	if v := m.View(); !v.MainOff || v.Second != "Not now" || m.Press(btnMain) != actNone || m.Press(btnSecond) != actNotNow {
		t.Fatalf("offline: %+v", v)
	}
	fine := look{kind: lookFine, settings: homeSettings()}
	m.Looked(fine)
	v := m.View()
	if v.Main != "Set up the VPN" || v.Route != "Goes through the VPN: Only your home network and servers." || v.Networks != "" || v.Steps[0].State != stepDone {
		t.Fatalf("ready: %+v", v)
	}
	m.Press(btnDetails)
	if v = m.View(); !strings.Contains(v.Networks, "10.8.0.0/24") || v.Details != "Hide details" {
		t.Fatalf("details: %+v", v)
	}
	if m.Press(btnMain) != actWork || m.Agreed == nil {
		t.Fatal("the yes does not start it")
	}
	m.Work()
	m.Ended(vpnResult{err: errors.New("cut off"), offline: true})
	if m.Page != pageOffline || m.Looked(fine) != actWork {
		t.Fatal("it does not go on by itself")
	}
	m.Work()
	m.Asked(askWider, homeSettings("0.0.0.0/0"), []string{"0.0.0.0/0"})
	if v = m.View(); v.Default != btnSecond || !strings.Contains(v.Text, "ALL internet traffic") || m.Press(btnMain) != actYes || m.Press(btnSecond) != actNo {
		t.Fatalf("wider: %+v", v)
	}

	// Cancel works until the server is switching keys; then the window waits.
	m.Page, m.At, m.Final = pageWorking, stepTested, true
	if m.Press(btnSecond) != actNone || m.Stopped {
		t.Fatal("cancelled too late")
	}
	if m.Final = false; m.Press(btnSecond) != actCancel {
		t.Fatal("no cancel")
	}
	if act, note := m.Ended(vpnResult{err: errCancelled, old: oldBack}); act != actClose || !strings.Contains(note, "is back") {
		t.Fatal(act, note)
	}
	if act, _ := m.Ended(vpnResult{err: errCancelled, old: oldSilent}); act != actNone || m.Page != pageFailed {
		t.Fatal("it closed although the old connection is not back")
	}
	if v = m.View(); v.Main != "Try again" || v.Steps[3].State != stepFailed || strings.Contains(v.Text, "is back") || m.Press(btnMain) != actLook {
		t.Fatalf("failed: %+v", v)
	}
	m.Page, m.Failed = pageFailed, oldOpen
	if m.Seen(&wire.Status{Phase: "active", Message: "The server did not take the new key."}) || !m.Seen(&wire.Status{Phase: "active", Message: "Connected with this PC's own key.", Old: "x"}) {
		t.Fatal("an open question that was settled later")
	}
	if v = m.View(); v.Extra != "Remove WireGuard" || !strings.HasPrefix(v.Text, "Restart this PC once") || m.Press(btnExtra) != actApps || m.Press(btnMain) != actClose {
		t.Fatalf("done: %+v", v)
	}

	// The switches show what the service has in place, not what was asked for.
	m.Service = &wire.Status{Phase: "active", Want: true, Protection: &wire.Protection{DNS: true, DNSHeld: true, Kill: true, Servers: []string{"10.8.0.1"}, Problem: "x"}}
	if v = m.View(); len(v.Switches) != 2 || !v.Switches[0].On || v.Switches[1].On || !strings.HasPrefix(v.Switches[1].Note, "Not in place") || v.Problem != noNames {
		t.Fatalf("switches: %+v", v)
	}
	if m.Press(btnKill) != actKill || m.Press(btnLeaks) != actLeaks {
		t.Fatal("the switches do nothing")
	}

	if m = (setupModel{Kind: fromFile, Page: pageReady, Back: true}); m.Press(btnSecond) != actNone || m.Press(btnKill) != actNone || m.Page != pageInput || m.View().Extra == "" {
		t.Fatal("no way back from the file")
	}
	if m = (setupModel{Kind: newPC, Page: pageFailed}); m.Press(btnMain) != actNone || m.Page != pageInput || !strings.Contains(m.View().Problem, "works once") {
		t.Fatal("a used code is tried again")
	}

	// A first try that failed says what is true, names the port, and "Try again" does the whole thing.
	for _, code := range []bool{true, false} {
		m = setupModel{Kind: fromFile, Code: code, Route: homeSettings("0.0.0.0/0"), At: stepFile}
		m.Route.Server.Endpoint = "192.0.2.1:51999"
		m.Ended(vpnResult{err: errors.New("The server did not answer."), old: oldOff})
		m.Service = &wire.Status{Phase: "idle"}
		if v = m.View(); m.Page != pageFailed || v.Problem != "The server did not answer." || !strings.Contains(v.Text, "works as before") ||
			!strings.Contains(v.Text, "UDP port 51999") || strings.Contains(v.Text, "keeps trying") || m.Press(btnMain) != actWork {
			t.Fatalf("a first try that failed: %+v", v)
		}
	}
	m = setupModel{Kind: newPC, Page: pageFailed, At: stepTested, Failed: oldNone, Route: homeSettings()}
	if v = m.View(); !strings.Contains(v.Text, "works as before") || !strings.Contains(v.Text, "UDP port 51820") {
		t.Fatalf("a code that did not work: %+v", v)
	}
	// Done, but nothing goes out yet: that is said.
	m = setupModel{Kind: fromFile, Code: true, Page: pageDone, Service: &wire.Status{Phase: "active", Want: true, Exit: "PIA", Protection: &wire.Protection{DNSHeld: true, DNS: true}}}
	if v = m.View(); !strings.Contains(v.Problem, "connecting to PIA") || strings.Contains(v.Switches[0].Note, "no DNS server") {
		t.Fatalf("done, while it waits: %+v", v)
	}

	// The code of a new server: two steps, and it is done.
	m = setupModel{Kind: fromFile, Code: true, Page: pageDone}
	if v = m.View(); len(v.Steps) != 2 || v.Main != "Done" || v.Heading != "The VPN is on" || m.Press(btnMain) != actClose {
		t.Fatalf("new server: %+v", v)
	}

	// The same code on a PC that has a VPN here: it is asked first, and Enter keeps the old one.
	m = setupModel{Kind: fromFile, Code: true, Page: pageAsk, Ask: askReplace, Route: homeSettings()}
	if v = m.View(); v.Main != "Replace" || v.Default != btnSecond || v.Route == "" || !strings.Contains(v.Text, "are deleted") ||
		m.Press(btnMain) != actYes || m.Press(btnSecond) != actNo {
		t.Fatalf("replace: %+v", v)
	}
	if v = (&setupModel{Kind: newPC}).View(); !strings.Contains(v.Text, "New server? Open the link") {
		t.Fatalf("the link of a new server is not explained: %s", v.Text)
	}
	for want, s := range map[string]*wire.Settings{
		"All internet traffic.":  homeSettings("0.0.0.0/1", "128.0.0.0/1"),
		"All internet traffic. ": homeSettings("::/0"),
		"Your home network and servers, and some addresses on the internet.": homeSettings("8.8.8.0/24"),
		"Only your home network and servers.":                                homeSettings("192.168.1.0/24", "fd00::/64"),
	} {
		if got := routeLine(s); got != strings.TrimSpace(want) {
			t.Errorf("%v: %q", s.Allowed, got)
		}
	}

	// It opens by itself only for a PC whose token may manage it and that has its VPN elsewhere.
	s := core.Settings{Address: "https://10.8.0.1:8090"}
	idle, active := &wire.Status{Phase: "idle"}, &wire.Status{Phase: "active"}
	no := s
	no.NoVPNSetup = true
	for i, c := range []struct {
		got, want bool
	}{
		{opensItself(s, may, true, true, false, nil), true},
		{opensItself(s, may, true, true, true, idle), true},
		{opensItself(s, nil, false, true, false, nil), false},
		{opensItself(s, may, true, true, true, active), false},
		{opensItself(s, may, true, true, true, nil), false}, // the service does not answer yet
		{opensItself(no, may, true, true, false, nil), false},
		{opensItself(s, may, true, false, false, nil), false},
	} {
		if c.got != c.want {
			t.Errorf("opens by itself, case %d: %v", i, c.got)
		}
	}

	// Every page: a way out, words on each button, no jargon.
	for _, name := range []string{"ready", "offline", "working", "wider", "failed", "done", "replace", "connect", "file"} {
		m, ok := exampleSetup(name)
		v := m.View()
		if !ok || v.Heading == "" || v.Text == "" || v.Main == "" && name != "working" || v.Second == "" && name != "done" && name != "file" || len(v.Steps) > 6 {
			t.Errorf("%s: %+v", name, v)
		}
		all := v.Heading + v.Text + v.Route + v.Problem
		for _, word := range []string{"tunnel", "peer", "endpoint", "handshake", brand.This.Tray} {
			if strings.Contains(strings.ToLower(all), strings.ToLower(word)) {
				t.Errorf("%s says %q: %s", name, word, all)
			}
		}
	}
	if _, ok := exampleSetup("x"); ok {
		t.Error("an unknown state was drawn")
	}
}

// A VPN file is enough: the window ends there, and signing in to a server is only offered.
func TestAFileAloneIsDone(t *testing.T) {
	m := setupModel{Kind: fromFile, Page: pageDone, FileKey: true, Alone: true}
	v := m.View()
	if v.Heading != "The VPN is on" || v.Main != "Done" || v.Fields || !strings.HasPrefix(v.Extra, "Connect to ") || len(v.Steps) != 2 {
		t.Fatalf("the last page: %+v", v)
	}
	for _, s := range v.Steps {
		if s.State != stepDone {
			t.Errorf("%q is not done", s.Text)
		}
	}
	if m.Press(btnExtra) != actNone || m.Page != pageInput || !m.View().Fields {
		t.Fatalf("the offer does not open the two boxes: %+v", m)
	}
	if m.Press(btnSecond) != actNone || m.Page != pageDone {
		t.Fatalf("Cancel does not go back to the VPN that is on: %+v", m)
	}
	if m.Press(btnMain) != actClose {
		t.Fatal("Done does not close the window")
	}
	for _, c := range [][3]string{{"", "", "Fill in both"}, {"", "x", "server address"}, {"x", "", "code or app token"}} {
		if got := missing(c[0], c[1]); !strings.Contains(got, c[2]) {
			t.Errorf("missing(%q, %q) = %q", c[0], c[1], got)
		}
	}
}

func (*fakePC) ExitUp(machine.ExitProfile) error       { return nil }
func (*fakePC) ExitDown()                              {}
func (*fakePC) ExitStats() (time.Time, uint64, uint64) { return time.Time{}, 0, 0 }

// exampleSetup is made-up data for every page.
func exampleSetup(state string) (setupModel, bool) {
	home := &wire.Settings{Allowed: []string{"10.8.0.0/24", "192.168.1.0/24"}, DNS: []string{"10.8.0.1"}, Server: wire.Place{Endpoint: "vpn.example.com:51820"}}
	m := setupModel{Route: home, Agreed: home, Address: "https://10.8.0.1:8090"}
	switch state {
	case "ready":
		m.Page, m.Auto, m.At = pageReady, true, stepInstalled
	case "offline":
		m.Page, m.Route, m.Agreed = pageOffline, nil, nil
	case "working":
		m.Page, m.At = pageWorking, stepTested
	case "wider":
		m.Page, m.Ask, m.At, m.Wider = pageAsk, askWider, stepKey, []string{"0.0.0.0/0"}
	case "failed":
		m.Page, m.At, m.Failed, m.Problem = pageFailed, stepTested, oldBack, "The server did not answer through the new connection."
	case "done":
		m.Page, m.SawOld = pageDone, true
		m.Service = &wire.Status{Phase: "active", Want: true, Connected: true,
			Protection: &wire.Protection{DNS: true, DNSHeld: true, Partial: true, Servers: home.DNS}}
	case "replace": // a new server's code on a PC with a VPN
		m.Page, m.Ask, m.Kind, m.Code, m.At = pageAsk, askReplace, fromFile, true, stepInstalled
	case "newdone":
		m.Page, m.Kind, m.Code = pageDone, fromFile, true
	case "file": // only the person's own file
		m.Page, m.Kind, m.FileKey, m.Alone = pageDone, fromFile, true, true
	case "connect": // a new PC
		m.Page, m.Kind, m.Route, m.Agreed = pageInput, newPC, nil, nil
	default:
		return m, false
	}
	return m, true
}
