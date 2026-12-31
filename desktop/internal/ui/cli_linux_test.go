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
	for _, want := range []string{"✓ VPN: connected", "Server: " + strings.TrimPrefix(in.URL, "https://"), "Internet: through your server", "DNS leak protection"} {
		if !strings.Contains(s.out.String(), want) {
			t.Errorf("no %q in:\n%s", want, s.out)
		}
	}
	if strings.Contains(s.out.String()+s.errs.String(), inviteToken) || strings.Contains(s.out.String()+s.errs.String(), sent.PrivateKey) {
		t.Error("the link or the key is on the screen")
	}
}

// A PC that has just joined says what the others call it, and asks once about their names: nobody has to know a command for it.
func TestNamesAfterJoin(t *testing.T) {
	join := func(typed string, me core.Me, yes bool) (*screen, []wire.Request) {
		in := newInvites(t)
		s := newScreen(t, in.link()+"\n"+typed)
		s.there, s.yes = !yes, yes
		me.Device, me.CanSetExit = "pc", true
		s.server.me = me
		args := []string{"join"}
		if yes {
			args = []string{"join", in.link()}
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
	public := core.Me{Host: "pc.int.example.com", Ending: "int.example.com", Names: []core.Name{{Name: "nas.int.example.com", Address: "10.8.0.9"}}}

	// The ending is a domain of the internet: it is asked, and a yes brings the names.
	s, names := join("y\ny\n", public, false)
	if len(names) != 1 || !names[0].Widen || names[0].Ending != "int.example.com" || names[0].Names["nas.int.example.com"] != "10.8.0.9" {
		t.Fatalf("%+v", names)
	}
	for _, want := range []string{"This PC: pc.int.example.com", "nas.int.example.com"} {
		if !strings.Contains(s.out.String(), want) {
			t.Errorf("no %q in:\n%s", want, s.out)
		}
	}
	if !strings.Contains(s.errs.String(), "say yes only when it is yours") {
		t.Errorf("the question: %s", s.errs)
	}
	// The list: this PC first, then the others with their address, their name and the word that is enough.
	s.out.Reset()
	for _, word := range []string{"list", "names", "devices"} {
		s.out.Reset()
		if code := s.run([]string{word}); code != cliDone || s.out.String() != "This PC: pc.int.example.com\n10.8.0.9        nas.int.example.com nas\n" {
			t.Errorf("%s: %d %q", word, code, s.out)
		}
	}
	if code := s.run([]string{"list", "more"}); code != cliUsage {
		t.Errorf("list with more: %d", code)
	}
	// A no, and nothing is taken. It says how to do it later.
	if s, names := join("y\nn\n", public, false); len(names) != 0 || !strings.Contains(s.out.String(), "names allow") {
		t.Errorf("%+v %s", names, s.out)
	}
	// --yes was a yes to the VPN, not to a domain: it is not taken, and it says how.
	if s, names := join("", public, true); len(names) != 0 || !strings.Contains(s.out.String(), "names allow") {
		t.Errorf("%+v %s", names, s.out)
	}
	// An ending that only exists in the VPN: nothing to ask.
	private := core.Me{Host: "pc.home", Ending: "home", Names: []core.Name{{Name: "nas.home", Address: "10.8.0.9"}}}
	if s, names := join("y\n", private, false); len(names) != 1 || names[0].Widen || !strings.Contains(s.out.String(), "This PC: pc.home") ||
		strings.Contains(s.errs.String(), "Use those names") {
		t.Errorf("%+v %s %s", names, s.out, s.errs)
	}
	// What is not a name of this server's is not shown as the name of this PC.
	for _, wrong := range []string{"www.example.org", "a.b.home", "pc.home\x1b[2J", "home", "PC.home"} {
		if s, _ := join("y\n", core.Me{Host: wrong, Ending: "home"}, false); strings.Contains(s.out.String(), "This PC:") {
			t.Errorf("%q is shown: %s", wrong, s.out)
		}
	}
	// A server from before this: no name, and nothing said about one.
	if s, names := join("y\n", core.Me{}, false); len(names) != 0 || strings.Contains(s.out.String(), "This PC:") {
		t.Errorf("%+v %s", names, s.out)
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
	if code := s.run([]string{"status"}); code != cliOff || !strings.Contains(s.out.String(), "sudo opsdesk-vpn join") {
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
	if code := s.run([]string{"exit"}); code != cliDone || !strings.Contains(s.out.String(), "✓ server") || !strings.Contains(s.out.String(), "  pia") {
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
