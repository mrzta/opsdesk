package ui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wintray/internal/core"
	"wintray/internal/vpn/wire"
)

// service is the VPN part as the command line sees it: it takes a file, holds the internet back until it is told where that goes, and forgets.
type service struct {
	mu   sync.Mutex
	st   wire.Status
	got  []wire.Request
	gone bool // it is not running
}

func (s *service) ask(r wire.Request) (wire.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return wire.Response{}, errors.New("The VPN part of this app is not running.")
	}
	if r.Op != wire.OpStatus {
		s.got = append(s.got, r)
	}
	out := wire.Response{}
	switch r.Op {
	case wire.OpImport:
		s.st = wire.Status{Phase: "active", Want: true, Waiting: true, Handshake: time.Now().Unix(), Here: "10.8.0.1", Imported: true, Protection: &wire.Protection{DNS: true}}
	case wire.OpExitKey:
		out.PublicKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	case wire.OpExit:
		switch {
		case r.Exit == nil:
			s.st.Waiting, s.st.Connected, s.st.Exit = false, true, ""
		case r.Exit.PublicKey == "":
			s.st.Waiting, s.st.Connected, s.st.Exit, s.st.ExitLost = false, false, r.Exit.Name, true
		default:
			s.st.Connected, s.st.ExitLost = true, false
		}
	case wire.OpUp, wire.OpDown:
		s.st.Want = r.Op == wire.OpUp
	case wire.OpBlock:
		s.st.Protection.Kill, s.st.Protection.KillHeld = r.On, r.On
	case wire.OpNames:
		s.st.Names = r.Names
	case wire.OpShare, wire.OpExitNode:
		now := wire.ShareStatus{Key: "key"}
		if s.st.Share != nil {
			now = *s.st.Share
		}
		switch {
		case r.Op == wire.OpExitNode:
			now.Exit = r.On
		case r.On && r.Link != nil:
			now.Link = r.Link
		case r.On:
			now.Net = "192.168.1.0/24"
		default:
			now.Net = ""
		}
		if s.st.Share = &now; now.Net == "" && !now.Exit {
			s.st.Share = nil
		}
	case wire.OpPeers:
		if s.st.Peers = wire.GoodPeers(r.Peers); s.st.DirectOff {
			s.st.Peers = nil
		}
	case wire.OpDirect:
		if s.st.DirectOff = !r.On; !r.On {
			s.st.Peers = nil
		}
	case wire.OpForget:
		s.st = wire.Status{Phase: "idle"}
	}
	st := s.st
	out.Status = &st
	return out, nil
}

func (s *service) ops() (out []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.got {
		out = append(out, r.Op)
	}
	return out
}

// answers is the server inside the VPN.
type answers struct {
	me     core.Me
	asked  []string
	direct *wire.Exit
	err    error
}

func (a *answers) Check(context.Context) (*core.Status, error) {
	return &core.Status{Me: a.me}, a.err
}

func (a *answers) DirectExit(_ context.Context, exit, key string) (*wire.Exit, string, error) {
	a.asked = append(a.asked, "direct "+exit)
	return a.direct, "", a.err
}

func (a *answers) SetExit(_ context.Context, exit string) (bool, string, error) {
	a.asked = append(a.asked, "set "+exit)
	a.me.Exit = exit
	return false, "198.51.100.7", a.err
}

func (a *answers) ShareLAN(_ context.Context, network, key string, exit bool) (*core.LAN, error) {
	a.asked = append(a.asked, strings.TrimSpace(fmt.Sprintf("share %s %s", network, map[bool]string{true: "exit"}[exit])))
	if a.err != nil {
		return nil, a.err
	}
	lan := &core.LAN{State: "off", Key: key}
	if network != "" {
		lan.State, lan.Net = "asked", network
	}
	if exit {
		lan.Exit = "asked"
	}
	a.me.LAN = lan
	return lan, nil
}

func (a *answers) WantDirect(_ context.Context, on bool, _ string) error {
	a.asked = append(a.asked, fmt.Sprintf("direct %v", on))
	a.me.PeerToPeer = on
	return a.err
}

func (a *answers) CloseIdleConnections() {}

// invites is a server with one invitation, for anna.
type invites struct {
	*httptest.Server
	mu     sync.Mutex
	joined []map[string]string
	looked int
}

const inviteToken = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func newInvites(t *testing.T) *invites {
	t.Helper()
	in := &invites{}
	peer := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	in.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		in.mu.Lock()
		defer in.mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /i/" + inviteToken:
			in.looked++
			fmt.Fprint(w, `<p>This is an invitation to the VPN on <strong>vpn</strong>, as <strong>anna</strong>.</p>`)
		case "POST /api/v1/people/join":
			asked := map[string]string{}
			_ = json.NewDecoder(r.Body).Decode(&asked)
			in.joined = append(in.joined, asked)
			conf := "[Interface]\nAddress = 10.8.0.2/24\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = " + peer + "\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 0.0.0.0/0\n"
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]string{"device": "pc", "person": "anna", "config": conf}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(in.Close)
	return in
}

func (in *invites) pin() string {
	sum := sha256.Sum256(in.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func (in *invites) link() string { return in.URL + "/i/" + inviteToken + "#cert=" + in.pin() }

func (in *invites) used() int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return len(in.joined)
}

type screen struct {
	*cli
	out, errs *bytes.Buffer
	service   *service
	server    *answers
	locked    bool // somebody else changes the exit node
}

func newScreen(t *testing.T, typed string) *screen {
	t.Helper()
	was := core.Home
	core.Home = t.TempDir()
	t.Cleanup(func() { core.Home = was })
	s := &screen{out: &bytes.Buffer{}, errs: &bytes.Buffer{}, service: &service{st: wire.Status{Phase: "idle"}}, server: &answers{me: core.Me{Device: "pc", CanSetExit: true}}}
	s.cli = &cli{in: bufio.NewReader(strings.NewReader(typed)), out: s.out, errs: s.errs, root: true, ask: s.service.ask,
		server: func(context.Context, core.Settings) (deviceServer, error) { return s.server, nil },
		secret: func(string) (string, error) { return "", errors.New("no terminal") },
		wait:   func() {},
		lock:   func(bool) (func(), bool) { return func() {}, !s.locked },
	}
	return s
}

func TestJoinInATerminal(t *testing.T) {
	in := newInvites(t)
	s := newScreen(t, in.link()+"\ny\n")
	s.there = true
	if code := s.run([]string{"join"}); code != cliDone {
		t.Fatalf("%d: %s", code, s.errs)
	}
	if !strings.Contains(s.errs.String(), "The invitation is for anna") || strings.Contains(s.errs.String(), "Press Cancel") {
		t.Errorf("the question: %s", s.errs)
	}
	if in.used() != 1 || in.joined[0]["token"] != inviteToken || len(in.joined[0]["machine"]) != 32 {
		t.Fatalf("the link: %v", in.joined)
	}
	// The key was made here: the service has the private half of what the server heard, and the internet waits until the server said where it goes.
	sent := s.service.got[0]
	if sent.Op != wire.OpImport || !sent.Replace || wire.Key(sent.PrivateKey) != nil || sent.Settings.Server.Endpoint != "203.0.113.5:51820" {
		t.Fatalf("%+v", sent)
	}
	if ops := strings.Join(s.service.ops(), " "); ops != "import exit" {
		t.Errorf("the service was asked: %s", ops)
	}
	if saved, err := core.LoadSettings(); err != nil || saved.Address != in.URL || saved.PinSHA256 != in.pin() {
		t.Errorf("saved: %+v %v", saved, err)
	}
	// What it shows at the end is the table of the devices: this PC is its first line.
	if first, _, _ := strings.Cut(s.out.String(), "\n"); len(strings.Fields(first)) != 4 || strings.Contains(s.out.String(), "VPN:") {
		t.Errorf("the table:\n%s", s.out)
	}
	if strings.Contains(s.out.String()+s.errs.String(), inviteToken) || strings.Contains(s.out.String()+s.errs.String(), sent.PrivateKey) {
		t.Error("the link or the key is on the screen")
	}
}

// A PC that has just joined has the names of the others at once. Nobody is asked, also not when they end in a domain of the internet,
// and what it shows is the table: this PC first, then the others, with whose they are and whether they are there.
func TestTheDevicesAfterJoin(t *testing.T) {
	join := func(me core.Me, yes bool) (*screen, []wire.Request) {
		in := newInvites(t)
		s := newScreen(t, in.link()+"\ny\n")
		s.there, s.yes = !yes, yes
		s.local = func() []netip.Prefix { return nil }
		me.Device, me.CanSetExit = "pc", true
		s.server.me = me
		args := []string{"up"}
		if yes {
			args = []string{"up", in.link()}
		}
		if code := s.run(args); code != cliDone {
			t.Fatalf("%d: %s", code, s.errs)
		}
		var names []wire.Request
		for _, r := range s.service.got {
			if r.Op == wire.OpNames {
				names = append(names, r)
			}
		}
		return s, names
	}
	public := core.Me{Host: "pc.int.example.com", Ending: "int.example.com", Address: "10.8.0.5", Person: "anna", Names: []core.Name{
		{Name: "tv.int.example.com", Address: "10.8.0.12", Device: "TV", Person: "ben"},
		{Name: "nas.int.example.com", Address: "10.8.0.9", Device: "NAS", Person: "anna", Online: true},
		{Name: "printer.int.example.com", Address: "192.168.1.20"}}} // added by hand: nobody's, and nobody knows whether it is on
	const table = "10.8.0.5       pc        anna   -\n10.8.0.9       nas       anna   online\n10.8.0.12      tv        ben    offline\n192.168.1.20   printer   -      -\n"
	for _, yes := range []bool{false, true} {
		s, names := join(public, yes)
		if len(names) != 1 || names[0].Ending != "int.example.com" || names[0].Names["nas.int.example.com"] != "10.8.0.9" || len(names[0].Names) != 3 {
			t.Fatalf("%+v", names)
		}
		if strings.Contains(s.errs.String(), "names") || !strings.HasPrefix(s.out.String(), table) {
			t.Errorf("asked %q, shown:\n%s", s.errs, s.out)
		}
		// The same under the words of before, and for who asks later.
		for _, word := range []string{"status", "list", "devices", "names"} {
			s.out.Reset()
			if code := s.run([]string{word}); code != cliDone || !strings.HasPrefix(s.out.String(), table) {
				t.Errorf("%s: %d\n%s", word, code, s.out)
			}
		}
		s.out.Reset()
		if code := s.run([]string{"names", "allow"}); code != cliDone || !strings.Contains(s.out.String(), "by themselves") {
			t.Errorf("names allow: %d %s", code, s.out)
		}
		// A script reads the same.
		s.out.Reset()
		s.json = true
		var seen struct {
			Name     string
			Machines []peer
		}
		if code := s.run([]string{"status"}); code != cliDone || json.Unmarshal(s.out.Bytes(), &seen) != nil || seen.Name != "pc.int.example.com" ||
			len(seen.Machines) != 4 || !seen.Machines[0].Self || seen.Machines[1].DNSName != "nas.int.example.com" || seen.Machines[1].Online == nil || !*seen.Machines[1].Online {
			t.Errorf("%d %s", code, s.out)
		}
		s.json = false
		// Its own address, and a ping by the word, the whole name or the address. Not of itself, and not of what is not there.
		s.out.Reset()
		if code := s.run([]string{"ip"}); code != cliDone || s.out.String() != "10.8.0.5\n" {
			t.Errorf("ip: %d %q %s", code, s.out, s.errs)
		}
		var pinged []string
		s.ping = func(address string) error { pinged = append(pinged, address); return nil }
		for _, name := range []string{"nas", "NAS.int.example.com", "10.8.0.9", "printer"} {
			if code := s.run([]string{"ping", name}); code != cliDone {
				t.Errorf("ping %s: %d %s", name, code, s.errs)
			}
		}
		if strings.Join(pinged, " ") != "10.8.0.9 10.8.0.9 10.8.0.9 192.168.1.20" {
			t.Errorf("pinged %v", pinged)
		}
		for _, name := range []string{"pc", "nobody", "nas.example.org"} {
			if code := s.run([]string{"ping", name}); code != cliNo || len(pinged) != 4 {
				t.Errorf("ping %s: %d %v", name, code, pinged)
			}
		}
		if code := s.run([]string{"ping"}); code != cliUsage {
			t.Errorf("ping alone: %d", code)
		}
	}
	// What is not a name of this server's is not shown as one: the device is there under what it is called.
	s, _ := join(core.Me{Host: "www.example.org", Ending: "home", Address: "10.8.0.5", Names: []core.Name{
		{Name: "bank.example.org", Address: "10.8.0.9", Device: "NAS\x1b[2J"}}}, false)
	if strings.Contains(s.out.String(), "bank") || strings.Contains(s.out.String(), "www") || strings.Contains(s.out.String(), "\x1b") || !strings.Contains(s.out.String(), "NAS") {
		t.Errorf("%q", s.out)
	}
	// A server from before this says no address and nobody's name: the lines are there, without what is not known.
	s, names := join(core.Me{Ending: "home", Names: []core.Name{{Name: "nas.home", Address: "10.8.0.9", Device: "NAS"}}}, false)
	lines := strings.Split(s.out.String(), "\n") // how wide the table is depends on what this computer is called
	if len(names) != 1 || len(lines) < 2 || strings.Join(strings.Fields(lines[1]), " ") != "10.8.0.9 nas - -" {
		t.Errorf("%+v\n%s", names, s.out)
	}
	// Who is not root can not read where the server is: the names that the service has, the address from the network card, and how to see more.
	s, _ = join(public, false)
	s.root, s.server.err = false, errors.New("not for you")
	s.service.st.Here, s.service.st.Names = "10.8.0.1", map[string]string{"nas.int.example.com": "10.8.0.9"}
	s.local = func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("192.168.1.7/24"), netip.MustParsePrefix("10.8.0.5/24")}
	}
	s.out.Reset()
	if code := s.run([]string{"status"}); code != cliDone || !strings.Contains(s.out.String(), "10.8.0.9   nas") || !strings.HasPrefix(s.out.String(), "10.8.0.5 ") ||
		!strings.Contains(s.out.String(), "# For who owns a device") {
		t.Errorf("%d\n%s", code, s.out)
	}
	s.out.Reset()
	if code := s.run([]string{"ip"}); code != cliDone || s.out.String() != "10.8.0.5\n" {
		t.Errorf("ip without root: %d %q", code, s.out)
	}
}

// The link works once. Nothing uses it up before somebody said yes, and nothing at all goes to a server that it does not name.
func TestALinkIsNotUsedForNothing(t *testing.T) {
	in := newInvites(t)
	posing := in.URL + "/i/" + inviteToken + "#cert=" + strings.Repeat("0", 64)
	for name, c := range map[string]struct {
		typed, link string
		change      func(*screen)
		says        string
	}{
		"no":             {typed: "n\n", link: in.link(), change: func(s *screen) { s.there = true }, says: "Nothing was changed."},
		"nobody there":   {link: in.link(), says: "add --yes"},
		"not root":       {link: in.link(), change: func(s *screen) { s.root, s.yes = false, true }, says: "sudo"},
		"no service":     {link: in.link(), change: func(s *screen) { s.service.gone, s.yes = true, true }, says: "sudo systemctl start opsdesk-vpn"},
		"another server": {link: posing, change: func(s *screen) { s.yes = true }, says: "posing"},
		"cut":            {link: in.URL + "/i/short", change: func(s *screen) { s.yes = true }, says: "not complete"},
		"only a name":    {link: "opsdesk://join?server=vpn.example.com&name=anna", change: func(s *screen) { s.yes = true }, says: "signin vpn.example.com anna"},
		"something else": {link: "vpn.example.com", change: func(s *screen) { s.yes = true }, says: "not the link of an invitation"},
	} {
		s := newScreen(t, c.typed)
		if c.change != nil {
			c.change(s)
		}
		before := in.looked
		if code := s.run([]string{"join", c.link}); code != cliNo || !strings.Contains(s.errs.String(), c.says) {
			t.Errorf("%s: %d %s", name, code, s.errs)
		}
		if in.used() != 0 || len(s.service.ops()) != 0 {
			t.Errorf("%s: the link was used, or the service changed: %v %v", name, in.joined, s.service.ops())
		}
		if asked := in.looked != before; asked != (name == "no" || name == "nobody there") {
			t.Errorf("%s: the server was asked: %v", name, asked)
		}
	}
}

func TestAnotherServerIsAQuestion(t *testing.T) {
	in := newInvites(t)
	s := newScreen(t, "")
	s.service.st = wire.Status{Phase: "active", Want: true, Connected: true}
	_ = core.SaveSettings(core.Settings{Address: "https://old.example.com:8090"})
	if code := s.run([]string{"join", in.link()}); code != cliNo || in.used() != 0 {
		t.Errorf("%d %s", code, s.errs)
	}
	s = newScreen(t, "y\ny\n")
	s.there = true
	s.service.st = wire.Status{Phase: "active", Want: true, Connected: true}
	_ = core.SaveSettings(core.Settings{Address: "https://old.example.com:8090"})
	if code := s.run([]string{"join", in.link()}); code != cliDone || in.used() != 1 || !strings.Contains(s.errs.String(), "takes its place") {
		t.Errorf("%d %s", code, s.errs)
	}
}

func TestStatusAndSwitches(t *testing.T) {
	s := newScreen(t, "")
	if code := s.run([]string{"status"}); code != cliOff || s.out.String() != "Logged out. To connect this PC: sudo opsdesk-vpn up.\n" {
		t.Errorf("%d %s", code, s.out)
	}
	s.service.st = wire.Status{Phase: "active", Want: true, Connected: true, Handshake: time.Now().Unix(), Protection: &wire.Protection{DNS: true, DNSHeld: true}}
	_ = core.SaveSettings(core.Settings{Address: "https://vpn.example.com:8090"})
	s.out.Reset()
	s.json = true
	var seen struct {
		Server string
		VPN    wire.Status
	}
	if code := s.run([]string{"status"}); code != cliDone || json.Unmarshal(s.out.Bytes(), &seen) != nil || seen.Server != "vpn.example.com:8090" || !seen.VPN.Connected {
		t.Errorf("%d %s", code, s.out)
	}
	// The kill switch is a question, as in the window.
	if code := s.run([]string{"kill-switch", "on"}); code != cliNo || len(s.service.ops()) != 0 {
		t.Errorf("%d %v", code, s.service.ops())
	}
	if code := s.run([]string{"kill-switch", "on", "--yes"}); code != cliDone || !s.service.st.Protection.Kill {
		t.Errorf("%d %s", code, s.errs)
	}
	s.service.st.Exit = "pia"
	if code := s.run([]string{"dns-protection", "off"}); code != cliNo || !strings.Contains(s.errs.String(), "stays on") {
		t.Errorf("%d %s", code, s.errs)
	}
	s.service.st.Exit = ""
	if code := s.run([]string{"down"}); code != cliDone || s.service.st.Want || s.run([]string{"status"}) != cliOff {
		t.Errorf("%d %s", code, s.errs)
	}
	if code := s.run([]string{"leave"}); code != cliDone || s.service.st.Phase != "idle" {
		t.Errorf("%d %s", code, s.errs)
	}
	if saved, _ := core.LoadSettings(); saved.Address != "" {
		t.Errorf("the server is still saved: %+v", saved)
	}
	for _, wrong := range [][]string{{"nothing"}, {"--force"}, {"status", "more"}, {"signin"}} {
		if code := s.run(wrong); code != cliUsage {
			t.Errorf("%v: %d", wrong, code)
		}
	}
}

func TestChooseTheExit(t *testing.T) {
	direct := &wire.Exit{Name: "pia"}
	s := newScreen(t, "")
	s.service.st = wire.Status{Phase: "active", Want: true, Connected: true, Handshake: 1, Here: "10.8.0.1"}
	s.server.me.Choices, s.server.me.Direct, s.server.direct = []string{"home", "pia"}, []string{"pia"}, direct
	_ = core.SaveSettings(core.Settings{Address: "https://vpn.example.com:8090"})
	if code := s.run([]string{"exit-node", "list"}); code != cliDone || !strings.HasPrefix(s.out.String(), "server   selected\nhome     -\npia      -\n") {
		t.Errorf("%d %s %s", code, s.out, s.errs)
	}
	if code := s.run([]string{"exit", "nowhere"}); code != cliNo || len(s.server.asked) != 0 {
		t.Errorf("%d %v", code, s.server.asked)
	}
	// One that the server carries: only the server hears of it.
	if code := s.run([]string{"exit", "HOME"}); code != cliDone || strings.Join(s.server.asked, ",") != "set home" || len(s.service.ops()) != 0 {
		t.Errorf("%d %v %v %s", code, s.server.asked, s.service.ops(), s.errs)
	}
	// One that this PC reaches by itself: the service holds everything back before the server is asked for anything.
	s.server.asked = nil
	if code := s.run([]string{"exit", "pia"}); code != cliDone || strings.Join(s.server.asked, ",") != "direct pia" || strings.Join(s.service.ops(), " ") != "exit exit_key exit" {
		t.Errorf("%d %v %v %s", code, s.server.asked, s.service.ops(), s.errs)
	}
	s.service.st.Want = false
	if code := s.run([]string{"exit", "server"}); code != cliNo || !strings.Contains(s.errs.String(), "opsdesk-vpn up") {
		t.Errorf("%d %s", code, s.errs)
	}
}

// Without a window somebody still has to tell the service where the internet goes, and to make the PC's own way to its exit node again.
func TestFollowTheServer(t *testing.T) {
	s := newScreen(t, "")
	f := &follower{c: s.cli}
	now := time.Now()
	if f.step(now); len(s.service.ops()) != 0 {
		t.Fatalf("without a VPN: %v", s.service.ops())
	}
	_ = core.SaveSettings(core.Settings{Address: "https://vpn.example.com:8090"})
	s.service.st = wire.Status{Phase: "active", Want: true, Waiting: true, Handshake: 1, Here: "10.8.0.1"}
	s.locked = true
	if f.step(now); len(s.service.ops()) != 0 {
		t.Fatalf("while a command changes it: %v", s.service.ops())
	}
	s.locked = false
	if f.step(now); strings.Join(s.service.ops(), " ") != "exit" || s.service.st.Waiting {
		t.Fatalf("where the internet goes: %v", s.service.ops())
	}
	for i := range 5 { // and then it is quiet
		f.step(now.Add(time.Duration(i) * time.Hour))
	}
	if len(s.service.ops()) != 1 {
		t.Fatalf("again and again: %v", s.service.ops())
	}
	// The owner chooses an exit node that this PC reaches by itself.
	s.server.me.Exit, s.server.me.Direct, s.server.direct = "pia", []string{"pia"}, &wire.Exit{Name: "pia"}
	later := now.Add(10 * time.Hour)
	f.step(later)
	if got := strings.Join(s.service.ops(), " "); got != "exit exit exit_key exit" || strings.Join(s.server.asked, ",") != "direct pia" {
		t.Fatalf("%s %v", got, s.server.asked)
	}
	// A server that does not answer is asked again later, not every second.
	s.server.me.Exit, s.server.err = "", errors.New("no answer")
	s.service.st = wire.Status{Phase: "active", Want: true, Waiting: true, Handshake: 1, Here: "10.8.0.1"}
	s.service.got = nil
	for i := range 20 {
		f.step(later.Add(time.Hour + time.Duration(i)*time.Second))
	}
	if n := len(s.server.asked); n != 1 {
		t.Errorf("asked %d times", n)
	}
	// Names of the other devices go to the service, which asks the person about a new ending.
	s.server.err, s.server.me.Names, s.server.me.Ending = nil, []core.Name{{Name: "nas.home", Address: "10.8.0.9"}}, "home"
	s.service.st = wire.Status{Phase: "active", Want: true, Connected: true, Handshake: 1, Here: "10.8.0.1"}
	s.service.got = nil
	f.step(later.Add(2 * time.Hour))
	if got := s.service.got; len(got) != 1 || got[0].Op != wire.OpNames || got[0].Widen || got[0].Names["nas.home"] != "10.8.0.9" {
		t.Errorf("%+v", got)
	}
}

// A PC without a screen shares the network it is on. The owner of the server allows it, and what follows the server brings that to the service.
func TestShareTheNetwork(t *testing.T) {
	s := newScreen(t, "")
	s.service.st = wire.Status{Phase: "active", Want: true, Connected: true, Handshake: 1, Here: "10.8.0.1"}
	if code := s.run([]string{"set", "--advertise-routes"}); code != cliNo || len(s.service.ops()) != 0 {
		t.Fatalf("without a server: %d %v", code, s.service.ops())
	}
	_ = core.SaveSettings(core.Settings{Address: "https://vpn.example.com:8090"})
	if code := s.run([]string{"set", "--advertise-routes=maybe"}); code != cliNo || len(s.service.ops()) != 0 {
		t.Fatalf("%d %v", code, s.service.ops())
	}
	if code := s.run([]string{"set", "--advertise-routes"}); code != cliDone || strings.Join(s.server.asked, ",") != "share 192.168.1.0/24" ||
		!strings.Contains(s.out.String(), "offers its network 192.168.1.0/24.") {
		t.Fatalf("%d %v %s %s", code, s.server.asked, s.out, s.errs)
	}
	if notes := shareNotes(s.service.st.Share, &core.Status{Me: s.server.me}); len(notes) != 1 || !strings.Contains(notes[0], "has to allow it") {
		t.Errorf("%q", notes)
	}
	// The owner says yes: the service gets the way there, once.
	f := &follower{c: s.cli}
	now := time.Now()
	s.service.got = nil
	s.server.me.LAN = &core.LAN{State: "on", Net: "192.168.1.0/24", Key: "key", PublicKey: "server", Endpoint: "10.8.0.0:51821", Address: "10.9.0.2"}
	for i := range 4 {
		f.step(now.Add(time.Duration(i) * time.Minute))
	}
	got := s.service.got
	if len(got) != 1 || got[0].Op != wire.OpShare || !got[0].On || got[0].Link == nil || got[0].Link.PublicKey != "server" {
		t.Fatalf("%+v", got)
	}
	// A server that does not take it: this PC does not offer it either.
	if code := s.run([]string{"set", "--advertise-routes=false"}); code != cliDone {
		t.Fatal(s.errs)
	}
	s.server.err, s.server.asked = errors.New("no"), nil
	if code := s.run([]string{"set", "--advertise-routes"}); code != cliNo || s.service.st.Share != nil {
		t.Errorf("%d %+v", code, s.service.st.Share)
	}
	s.server.err = nil
	if code := s.run([]string{"set", "--advertise-routes=false"}); code != cliDone || s.service.st.Share != nil || s.server.me.LAN.State != "off" {
		t.Errorf("%d %+v %+v", code, s.service.st.Share, s.server.me.LAN)
	}
	// As an exit node, beside a network: one does not end the other, and the server hears of both each time.
	s.server.asked = nil
	if code := s.run([]string{"up", "--advertise-exit-node", "--advertise-routes"}); code != cliDone {
		t.Fatalf("%d %s", code, s.errs)
	}
	if got := strings.Join(s.server.asked, ","); got != "share 192.168.1.0/24,share 192.168.1.0/24 exit" || !s.service.st.Share.Exit {
		t.Fatalf("%s %+v", got, s.service.st.Share)
	}
	if notes := shareNotes(s.service.st.Share, &core.Status{Me: s.server.me}); len(notes) != 2 || !strings.Contains(notes[1], "exit node") {
		t.Errorf("%q", notes)
	}
	if code := s.run([]string{"set", "--advertise-routes=false"}); code != cliDone || s.service.st.Share == nil || !s.service.st.Share.Exit || s.server.me.LAN.Exit != "asked" {
		t.Errorf("%d %+v %+v", code, s.service.st.Share, s.server.me.LAN)
	}
	if code := s.run([]string{"set", "--advertise-exit-node=false"}); code != cliDone || s.service.st.Share != nil || s.server.me.LAN.Exit != "" {
		t.Errorf("%d %+v %+v", code, s.service.st.Share, s.server.me.LAN)
	}
}

// Other devices without the server in between: the server is asked, and what follows it brings the devices to the service.
func TestDirectToOtherDevices(t *testing.T) {
	s := newScreen(t, "")
	s.service.st = wire.Status{Phase: "active", Want: true, Connected: true, Handshake: 1, Here: "10.8.0.1", Reaches: true}
	_ = core.SaveSettings(core.Settings{Address: "https://vpn.example.com:8090"})
	if code := s.run([]string{"set", "--direct"}); code != cliDone || strings.Join(s.server.asked, ",") != "direct true" {
		t.Fatalf("%d %v %s", code, s.server.asked, s.errs)
	}
	nas := wire.Peer{Address: "10.8.0.9", PublicKey: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Endpoint: "198.51.101.9:51820"}
	s.server.me.Peers, s.server.me.Names = []wire.Peer{nas}, []core.Name{{Name: "", Address: "10.8.0.9", Device: "nas", Online: true}}
	s.server.me.Address = "10.8.0.2"
	f := &follower{c: s.cli}
	now := time.Now()
	s.service.got = nil
	for i := range 4 {
		f.step(now.Add(time.Duration(i) * time.Minute))
	}
	told := 0
	for _, r := range s.service.got {
		if r.Op == wire.OpPeers && len(r.Peers) == 1 && r.Peers[0] == nas {
			told++
		}
	}
	if told != 1 {
		t.Fatalf("told %d times: %+v", told, s.service.got)
	}
	if code := s.run([]string{"status"}); code != cliDone || !strings.Contains(s.out.String(), "online, through the server") {
		t.Errorf("%d %s %s", code, s.out, s.errs)
	}
	s.service.st.Direct = []string{"10.8.0.9"}
	s.out.Reset()
	if code := s.run([]string{"status"}); code != cliDone || !strings.Contains(s.out.String(), "online, direct") {
		t.Errorf("%d %s %s", code, s.out, s.errs)
	}
	if code := s.run([]string{"set", "--direct=false"}); code != cliDone || s.server.me.PeerToPeer || len(s.service.st.Peers) != 0 {
		t.Errorf("%d %+v", code, s.service.st.Peers)
	}
	// What follows the server still has the devices from before, and a yes. The person's no is the last word.
	f.status.Me.PeerToPeer, f.status.Me.Peers = true, []wire.Peer{nas}
	s.server.asked = nil
	for i := range 4 {
		f.step(now.Add(time.Duration(10+i) * time.Minute))
	}
	if len(s.service.st.Peers) != 0 || !s.service.st.DirectOff || strings.Contains(strings.Join(s.server.asked, ","), "direct true") {
		t.Errorf("the no is overruled: %+v %v", s.service.st, s.server.asked)
	}
}

// After the app with a window, the program for a terminal knows the same server: nobody needs a new invitation.
func TestTheServerOfTheWindowIsTakenOver(t *testing.T) {
	newScreen(t, "")
	dir := t.TempDir()
	file := filepath.Join(dir, "tray.json")
	pin := strings.Repeat("ab", 32)
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"", "{", `{"address":"http://vpn.example.com:8090"}`, `{"address":"https://vpn.example.com:8090/x"}`,
		`{"address":"https://a@vpn.example.com"}`, `{"address":"https://vpn.example.com:8090","pin_sha256":"zz"}`} {
		if write(bad); adopt(file) {
			t.Errorf("took %q", bad)
		}
	}
	link := filepath.Join(dir, "link.json")
	write(`{"address":"https://vpn.example.com:8090","pin_sha256":"` + pin + `","no_vpn_setup":true}`)
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if adopt(link) || adopt(filepath.Join(dir, "none.json")) || adopt("") {
		t.Error("a link, or nothing, is taken")
	}
	if !adopt(file) {
		t.Fatal("not taken over")
	}
	if s, err := core.LoadSettings(); err != nil || s.Address != "https://vpn.example.com:8090" || s.PinSHA256 != pin || s.NoVPNSetup {
		t.Errorf("%+v %v", s, err)
	}
	write(`{"address":"https://other.example.com:8090"}`)
	if adopt(file) {
		t.Error("it knows a server, and takes another one")
	}
}
