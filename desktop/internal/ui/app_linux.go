package ui

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/desk/address"
	"wintray/internal/desk/invitation"
	"wintray/internal/desk/probe"
	"wintray/internal/desk/single"
	"wintray/internal/safe"
	"wintray/internal/vpn/linux"
	"wintray/internal/vpn/wire"
	"wintray/internal/window"
)

// The app on Ubuntu. It has the same rules as the one on Windows and the same view, and it ends with its window: the VPN itself is in
// the service (internal/vpn/linux), which goes on. All of app belongs to one goroutine; others hand it work with post.

type app struct {
	do  chan func()
	win *pane

	settings core.Settings
	status   *core.Status
	update   core.Update
	vpn      *wire.Status
	seen     bool
	away     string // why the service does not answer
	since    int64

	stopServer context.CancelFunc
	gen        int // answers for an earlier server are too late

	login    window.Login
	at       string // the server that was found
	turn     int    // answers for an earlier turn are too late
	changing bool   // this PC is being connected

	boxes []box
	count int

	exitBusy  bool
	exitStop  context.CancelFunc
	exitThen  func()
	exitTimes exitTimes // when it tries its exit node again
	exitSaid  string
	exits     map[string]string

	tellNext time.Time
	peering  bool // it is being said that the other devices are reached without the server, and which ones
	peerNext time.Time
	telling  bool
	checking bool

	shareBusy  bool
	shareSaid  string
	updating   bool // the service was asked to update the package
	updateSaid string
	shareNext  time.Time

	leaks window.LeakInfo
}

type box struct {
	view window.BoxView
	then func(yes bool)
}

const loginPort = "8090"

// stderr goes to the journal.
func logApp(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%.1000s\n", window.Clean(fmt.Sprintf(format, a...), 1000))
}

// Run is the app, until its window closes.
func Run() {
	if err := run(); err != nil {
		logApp("[error] %v", err)
		os.Exit(1)
	}
}

func run() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	home, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	home = filepath.Join(home, brand.This.Folder)
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	link := ""
	if len(os.Args) > 1 {
		link = os.Args[1]
	}
	calls, err := single.Only(filepath.Join(home, "app.sock"), single.Call{Link: link, Token: cmp.Or(os.Getenv("XDG_ACTIVATION_TOKEN"), os.Getenv("DESKTOP_STARTUP_ID"))})
	if err != nil || calls == nil { // nil: it is open already, and comes to the front
		return err
	}
	defer calls.Close()
	a := &app{do: make(chan func(), 1024), update: core.Update{Link: core.Connecting}}
	if a.settings, err = core.LoadSettings(); err != nil {
		a.tell("Settings", err.Error())
	}
	closed := make(chan error, 1)
	a.win, err = openPane(filepath.Join(filepath.Dir(self), "opsdesk-window"), filepath.Join(home, "window.txt"),
		func(act window.Action) { a.post(func() { a.act(act) }) }, func(err error) { closed <- err })
	if err != nil {
		return err
	}
	go single.Answer(calls, func(c single.Call) {
		a.post(func() {
			a.win.show(c.Token)
			a.invited(c.Link)
		})
	})
	go safe.Loop(logApp, "look at the service", nil, a.watch)
	a.post(func() { a.invited(link) })
	for {
		select {
		case f := <-a.do:
			safe.Do(logApp, "task", f)
			a.push()
		case err := <-closed:
			if a.stopServer != nil {
				a.stopServer()
			}
			return err
		}
	}
}

func (a *app) post(f func()) { a.do <- f }

// work runs f beside, and then its result on the app's own goroutine, also after a fault.
func work[T any](a *app, name string, f func() (T, error), then func(T, error)) {
	go func() {
		var out T
		err := safe.Call(logApp, name, func() (err error) { out, err = f(); return err })
		a.post(func() { then(out, err) })
	}()
}

// ---- the window

func ubuntu(s string) string { return strings.ReplaceAll(s, "Windows", "Ubuntu") } // in our own sentences only, never in a name

func (a *app) push() {
	pc, _ := os.Hostname()
	in := window.Input{Settings: a.settings, PCName: pc, Update: a.update, Status: withOwnExit(a.status, a.vpn), VPN: a.vpn, VPNInstalled: true, Payload: true,
		ConnectedSince: a.since, ExitSaid: a.exitSaid, ShareSaid: a.shareSaid, Addresses: a.exits, Leaks: a.leaks, CheckingLeaks: a.checking, StartupEnabled: true,
		ExitWhy: core.ExitWhy(a.status, a.update.Link == core.Live), UpdaterOff: linux.Updates(),
		Device: a.settings.Address != "" && a.vpn.There(), Seen: a.seen, Login: a.login}
	if linux.Packaged() {
		in.AppUpdate = window.AppUpdate{Checking: a.updating, Said: cmp.Or(a.updateSaid, "The package looks for a new version once a day and installs it by itself.")}
	}
	if in.Login.Problem == "" {
		in.Login.Problem = a.away
	}
	in.Login.Busy = in.Login.Busy || a.changing
	if len(a.boxes) > 0 {
		in.Box = &a.boxes[len(a.boxes)-1].view
	}
	v := window.BuildView(in)
	v.VPN.Title, v.VPN.Line, v.Names.Note, v.Leaks.Line = ubuntu(v.VPN.Title), ubuntu(v.VPN.Line), ubuntu(v.Names.Note), ubuntu(v.Leaks.Line)
	for i := range v.Notices {
		n := &v.Notices[i]
		n.Title, n.Text = ubuntu(n.Title), ubuntu(n.Text)
	}
	v.App.Text = "New versions are at github.com/mrzta/opsdesk-vpn."
	data, err := json.Marshal(v)
	if err == nil {
		a.win.view(data)
	}
}

// ask asks something over the page. careful: Enter gives the safe answer. The first line of the text is the better title.
func (a *app) ask(title, text, yes, no string, careful bool, then func(bool)) {
	if first, rest, more := strings.Cut(text, "\n\n"); more && len(first) < 80 {
		title, text = first, rest
	}
	a.count++
	a.boxes = append(a.boxes, box{window.BoxView{ID: strconv.Itoa(a.count), Title: title, Text: ubuntu(text), Yes: yes, No: no, Careful: careful}, then})
}

func (a *app) tell(title, text string) { a.ask(title, text, "", "OK", false, func(bool) {}) }

func (a *app) act(act window.Action) {
	switch act.Name {
	case "box":
		if n := len(a.boxes); n > 0 && a.boxes[n-1].view.ID == act.Question {
			b := a.boxes[n-1]
			a.boxes = a.boxes[:n-1]
			b.then(act.On && b.view.Yes != "")
		}
	case "setup":
		a.openLogin()
	case "other_server":
		work(a, "disconnect", func() (int, error) { return 0, letGo(askService) }, func(_ int, err error) {
			if err != nil {
				a.tell(vpnName, "The VPN could not be switched off. "+sentence(err.Error()))
				return
			}
			a.openLogin()
		})
	case "sign_in":
		a.openLogin()
		if host := strings.TrimPrefix(a.settings.Address, "https://"); host != "" {
			a.at, a.login.Server, a.login.Who = a.settings.Address, host, true
		}
	case "login_server":
		a.server(act.Server)
	case "login":
		a.person(act.Person, act.Password)
	case "login_back":
		a.turn++
		if a.login.Who {
			a.login.Who, a.login.Busy, a.login.Problem = false, false, ""
		} else {
			a.login = window.Login{}
		}
	case "connect":
		a.request(wire.Request{Op: wire.OpUp})
	case "disconnect":
		a.request(wire.Request{Op: wire.OpDown})
	case "set_dns":
		if a.vpn != nil && a.vpn.Exit != "" && !act.On {
			a.tell("DNS leak protection stays on", "While this PC connects straight to an exit node, names are only asked there.")
			return
		}
		a.request(wire.Request{Op: wire.OpLeaks, On: act.On})
	case "set_kill":
		if !act.On {
			a.request(wire.Request{Op: wire.OpBlock})
		} else if a.vpn != nil && a.vpn.Protection != nil {
			a.ask(vpnName, KillPrompt(a.vpn.Protection), "Switch It On", "Cancel", true, func(yes bool) {
				if yes {
					a.request(wire.Request{Op: wire.OpBlock, On: true})
				}
			})
		}
	case "set_share":
		a.setShare(act.On)
	case "set_direct":
		a.setDirect(act.On)
	case "check_leaks":
		a.checkLeaks()
	case "check_app_updates":
		a.checkUpdate()
	case "choose_exit":
		if a.status != nil && a.update.Link == core.Live && act.Exit != withOwnExit(a.status, a.vpn).Me.Exit {
			a.changeExit(act.Exit, false)
		}
	case "use_server":
		a.changeExit("", false)
	case "open_app":
		if url, err := core.PageURL(a.settings.Address, "/app"); err == nil {
			a.browse(url)
		}
	case "about":
		a.tell("About "+vpnName, vpnName+" "+core.Version+"\nIt uses the WireGuard that is part of Linux. \"WireGuard\" is a registered trademark of Jason A. Donenfeld.")
	case "disconnect_all":
		a.signOut()
	}
}

const vpnName = "OpsDesk VPN"

func (a *app) browse(url string) {
	cmd := exec.Command("xdg-open", url)
	if err := cmd.Start(); err != nil {
		a.tell("The browser did not open", "Open this page yourself: "+url)
		return
	}
	go func() { _ = cmd.Wait() }()
}

// ---- the service

func askService(r wire.Request) (wire.Response, error) {
	out, err := linux.Ask(r)
	if err == nil && out.Error != "" {
		err = errors.New(out.Error)
	}
	return out, err
}

func (a *app) request(r wire.Request) {
	work(a, "request", func() (wire.Response, error) { return askService(r) }, func(out wire.Response, err error) {
		if out.Status != nil {
			a.heard(out.Status)
		}
		if err != nil {
			a.tell(vpnName, sentence(err.Error()))
		}
	})
}

// watch looks at the service every few seconds, and every second while somebody waits for it.
func (a *app) watch() {
	allowed := false
	for {
		out, err := askService(wire.Request{Op: wire.OpStatus})
		if !allowed {
			if todo := linux.Missing(); todo != "" {
				err = errors.New(todo)
			} else {
				allowed = true
			}
		}
		a.post(func() {
			a.seen, a.away = true, ""
			if err != nil {
				a.away = err.Error()
			}
			a.heard(out.Status)
			a.tendExit()
			a.tendNames()
			a.tendShare()
			a.tendPeers()
		})
		if st := out.Status; st != nil && st.Want && !st.Connected {
			time.Sleep(time.Second)
			continue
		}
		time.Sleep(3 * time.Second)
	}
}

func (a *app) heard(st *wire.Status) {
	was := a.since != 0
	a.vpn = st
	switch on := st != nil && st.Phase == "active" && st.Want && st.Connected; {
	case !on:
		a.since = 0
	case !was:
		a.since = time.Now().Unix()
		if a.update.Link == core.Offline { // the server is in reach again
			a.follow()
		}
	}
	if a.stopServer == nil && a.settings.Address != "" && st.There() {
		a.follow()
	}
}

// inVPN is the server's address inside the VPN. While the VPN is only being made anew it waits; "" when there is none.
func inVPN(ctx context.Context) string {
	for {
		out, err := askService(wire.Request{Op: wire.OpStatus})
		if err != nil || !out.Status.There() || !out.Status.Want {
			return ""
		}
		if out.Status.Here != "" && out.Status.Handshake != 0 {
			return out.Status.Here
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func (a *app) unfollow() {
	a.gen++
	if a.stopServer != nil {
		a.stopServer()
		a.stopServer = nil
	}
}

// follow keeps looking at what the server says about this PC.
func (a *app) follow() {
	a.unfollow()
	client, err := core.NewDevice(a.settings, inVPN)
	if err != nil {
		a.update = core.Update{Link: core.Offline, Status: a.status, Why: err.Error()}
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.stopServer = cancel
	gen, updates := a.gen, make(chan core.Update, 16)
	go safe.Loop(logApp, "server", ctx.Done(), func() { client.Run(ctx, updates) })
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case u := <-updates:
				a.post(func() {
					if gen != a.gen {
						return
					}
					if u.Link == core.Offline && a.update.Link != core.Offline {
						logApp("[warn] server: %s", cmp.Or(u.Detail, u.Why))
					}
					if a.update = u; u.Status != nil {
						a.status = u.Status
					}
				})
			}
		}
	}()
}

// device is this PC asking for itself, inside the VPN. When the saved port is not there, it is the usual one at the server's own address, with the
// certificate that is known. When none is, with whatever it has: WireGuard proves that it is the server, and nothing secret is sent.
func device(ctx context.Context, settings core.Settings) (*core.Client, error) {
	saved, err := core.NewDevice(settings, inVPN)
	if err == nil {
		if err = saved.Reach(ctx); err == nil {
			return saved, nil
		}
		saved.CloseIdleConnections()
	}
	at := "https://" + inVPN(ctx) + ":" + loginPort
	pin := cmp.Or(settings.PinSHA256, probe.OwnCertificate(ctx, at))
	if pin == "" {
		return nil, errors.New("Your server's page does not answer inside the VPN, so nothing goes out yet. If you use no exit node, press \"Go out through your server\".")
	}
	return core.NewDevice(core.Settings{Address: at, PinSHA256: pin}, inVPN)
}

// ---- connecting this PC

func (a *app) openLogin() {
	a.turn++
	a.login, a.at = window.Login{Open: true}, ""
}

// step runs a part of the sign-in; its answer counts only when the person did nothing else meanwhile.
func step[T any](a *app, name string, f func(context.Context) (T, error), then func(T, error)) {
	a.turn++
	turn := a.turn
	a.login.Busy, a.login.Problem = true, ""
	work(a, name, func() (T, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		return f(ctx)
	}, func(out T, err error) {
		if turn == a.turn {
			a.login.Busy = false
			then(out, err)
		}
	})
}

func (a *app) says(problem string) { a.login.Problem = sentence(problem) }

// invited takes a link that opened the app: the one of the invitation's page, or the invitation itself.
func (a *app) invited(link string) {
	if link == "" || a.changing {
		return
	}
	a.openLogin()
	// Anything can open a link, so no server hears from this PC before the person said yes.
	l, ok, err := invitation.ReadLink(link)
	switch {
	case err != nil:
		a.says(err.Error())
		return
	case !ok && invitation.Is(link):
		a.server(link) // that only fills the page in
		return
	case !ok:
		a.says("that is not the link of an invitation. Paste the server's address here instead")
		return
	}
	a.ask("Join this VPN?", handedText(l.Origin), "Join", "Cancel", false, func(yes bool) {
		if yes {
			a.invitation(l, true)
		}
	})
}

// server takes what was typed or pasted on the first page.
func (a *app) server(typed string) {
	if a.changing || a.login.Busy {
		return
	}
	typed = strings.TrimSpace(typed)
	a.login.Problem, a.login.Note = "", ""
	if invitation.Is(typed) {
		server, name, err := invitation.Parse(typed)
		if err != nil {
			a.says(err.Error())
			return
		}
		a.login.Server, a.login.Name = server, name
		a.login.Note = "From an invitation, for " + name + ". Go on only if you know this server. The password is on the page of the invitation."
		return
	}
	if l, ok, err := invitation.ReadLink(typed); ok {
		if err != nil {
			a.says(err.Error())
			return
		}
		a.invitation(l, false)
		return
	}
	if whole := setupLink(typed); whole != "" {
		a.browse(whole)
		a.says(loginLink)
		return
	}
	tries, err := address.Candidates(typed)
	if err != nil {
		a.says(err.Error())
		return
	}
	a.login.Server = typed
	step(a, "look for the server", func(context.Context) (string, error) {
		at, problem := findOpsDesk(tries)
		if problem != "" {
			return "", errors.New(problem)
		}
		return at, nil
	}, func(at string, err error) {
		if err != nil {
			a.says(err.Error())
			return
		}
		a.at, a.login.Who = at, true
	})
}

// invitation looks at a one-time link, asks unless the person agreed already, and only then uses it up.
func (a *app) invitation(l invitation.Link, agreed bool) {
	type answer struct {
		found invitation.Found
		pin   string
	}
	step(a, "invitation", func(ctx context.Context) (out answer, err error) {
		out.found, out.pin, err = l.Known(ctx)
		return out, err
	}, func(out answer, err error) {
		if err != nil {
			a.says(err.Error())
			return
		}
		if agreed {
			a.join(l, out.found, out.pin)
			return
		}
		a.ask("Join this VPN?", joinText(out.found, l.Origin), "Join", "Cancel", false, func(yes bool) {
			if yes {
				a.join(l, out.found, out.pin)
			}
		})
	})
}

func (a *app) join(l invitation.Link, f invitation.Found, pin string) {
	step(a, "join", func(ctx context.Context) (joined, error) {
		if _, err := askService(wire.Request{Op: wire.OpStatus}); err != nil { // the link works once: not for nothing
			return joined{}, err
		}
		return joinWith(ctx, l, f, pin, machineID())
	}, func(j joined, err error) {
		if j.opened.Password != "" {
			a.tell("Write your password down", passwordText(l, j.opened))
			a.at, a.login.Server, a.login.Name, a.login.Who = l.Origin, strings.TrimPrefix(l.Origin, "https://"), j.opened.Person, true
		}
		if err != nil {
			a.says(err.Error())
			return
		}
		a.bring(j.conf, j.where)
	})
}

// person signs in and connects.
func (a *app) person(name, password string) {
	name = strings.TrimSpace(name)
	switch {
	case a.changing || a.login.Busy || a.at == "":
		return
	case name == "" || strings.TrimSpace(password) == "":
		a.says("Type your name and your password.")
		return
	}
	a.login.Name = name
	type answer struct {
		conf  string
		where core.Settings
	}
	at := a.at
	step(a, "sign in", func(ctx context.Context) (out answer, err error) {
		pc, _ := os.Hostname()
		out.conf, out.where, err = core.SignIn(ctx, at, name, password, pc, machineID())
		return out, err
	}, func(out answer, err error) {
		if err != nil {
			logApp("[warn] sign in: %v", err)
			a.says(err.Error())
			return
		}
		a.bring(out.conf, out.where)
	})
}

// bring connects with the settings that the server gave. A VPN of another server that is here already is a question.
func (a *app) bring(conf string, to core.Settings) {
	s, private, err := wire.ParseConf(conf)
	if err != nil {
		a.says("The settings that your server gave are not valid: " + err.Error())
		return
	}
	start := func() {
		a.changing = true
		work(a, "connect", func() (vpnResult, error) {
			res := bring(askService, wire.Request{Op: wire.OpImport, Settings: s, PrivateKey: private, Replace: true}, func() {}, func() { time.Sleep(time.Second) })
			return res, res.err
		}, func(res vpnResult, err error) {
			a.changing = false
			if err != nil {
				logApp("[warn] connect: %v", err)
				a.login.Open = true
				a.says("The VPN did not connect, so nothing was changed. " + sentence(err.Error()) + " Is the VPN's UDP port open on the server?")
				return
			}
			a.unfollow()
			a.turn++
			a.login, a.at, a.status, a.update = window.Login{}, "", nil, core.Update{Link: core.Connecting}
			a.settings.Address, a.settings.PinSHA256 = to.Address, to.PinSHA256
			if err := core.SaveSettings(a.settings); err != nil {
				a.tell(vpnName, "The VPN works, but the server's address could not be saved. "+err.Error())
			}
			a.heard(res.status)
			a.follow()
			a.tendExit()
		})
	}
	if !a.vpn.There() || a.settings.Address == to.Address && samePin(a.settings.PinSHA256, to.PinSHA256) {
		start()
		return
	}
	a.ask("Replace the VPN of this PC?", "This PC already has a VPN here, with another server. The new one takes its place.", "Replace", "Cancel", true, func(yes bool) {
		if yes {
			start()
		}
	})
}

func (a *app) signOut() {
	if a.changing {
		return
	}
	a.ask("Sign out on this PC?", "The VPN is switched off, and this PC's connection is deleted. To connect again you need the server, your name and your password.", "Sign Out", "Cancel", true, func(yes bool) {
		if !yes {
			return
		}
		work(a, "sign out", func() (wire.Response, error) { return askService(wire.Request{Op: wire.OpForget}) }, func(out wire.Response, err error) {
			if err != nil {
				a.tell("Sign out", "The VPN could not be switched off, so nothing was deleted. "+sentence(err.Error()))
				return
			}
			a.unfollow()
			a.settings, a.status, a.update, a.login = core.Settings{}, nil, core.Update{Link: core.Connecting}, window.Login{}
			a.exitSaid, a.leaks = "", window.LeakInfo{}
			if err := core.SaveSettings(a.settings); err != nil {
				a.tell("Sign out", err.Error())
			}
			a.heard(out.Status)
		})
	})
}

// machineID is this PC's own number, so that signing in again gives the same device. SignIn sends only a hash of it.
func machineID() string {
	if id, err := os.ReadFile("/etc/machine-id"); err == nil && len(strings.TrimSpace(string(id))) == 32 {
		return strings.TrimSpace(string(id))
	}
	pc, _ := os.Hostname()
	return "opsdesk-" + pc
}

// ---- exit nodes, names and leaks

func (a *app) tendExit() {
	exit, now := exitToMake(a.status, a.update.Link == core.Live, a.vpn), time.Now()
	try, settled := a.exitTimes.due(exit, a.vpn, a.exitBusy || a.changing, now)
	if settled {
		a.exitSaid = ""
	}
	if try {
		a.exitTimes.tried(exit, now)
		a.changeExit(exit, true)
	}
}

// changeExit sends one change. quiet: nobody just asked for it; without an exit node it is still to be found out where the internet goes.
func (a *app) changeExit(exit string, quiet bool) {
	if a.exitBusy {
		if !quiet {
			a.exitThen = func() { a.changeExit(exit, false) }
			a.exitStop()
		}
		return
	}
	vpn := a.vpn
	if vpn == nil || vpn.Phase != "active" {
		return
	}
	a.exitThen = nil
	alone := vpn.Waiting && exit == "" // the service can be told without a server that answers
	find := quiet && exit == ""
	direct := exit != "" && (quiet || a.status != nil && slices.Contains(a.status.Me.Direct, exit))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	a.exitBusy, a.exitStop = true, cancel
	gen, settings := a.gen, a.settings
	todo := exitWork{ask: askService, server: func(ctx context.Context) (exitServer, error) { return device(ctx, settings) },
		held: func(st *wire.Status) { a.post(func() { a.heard(st) }) }}
	type answer struct {
		exit, address string
		now           *wire.Status
	}
	work(a, "exit node", func() (out answer, err error) {
		defer cancel()
		out.exit = exit
		switch {
		case find:
			out.exit, out.now, err = todo.find(ctx)
		case direct:
			out.now, err = todo.connect(ctx, exit)
		default:
			var client *core.Client
			if client, err = device(ctx, settings); err == nil {
				_, out.address, err = client.SetExit(ctx, exit)
				client.CloseIdleConnections()
			}
			if err != nil && alone {
				logApp("[warn] exit: the server was not told: %v", err)
				err = nil
			}
			if err == nil && (vpn.Exit != "" || vpn.Waiting) {
				var told wire.Response
				told, err = askService(wire.Request{Op: wire.OpExit})
				out.now = told.Status
			}
		}
		return out, err
	}, func(out answer, err error) {
		a.exitBusy = false
		if out.now != nil {
			a.heard(out.now)
		}
		if then := a.exitThen; then != nil {
			a.exitThen = nil
			then()
			return
		}
		if gen != a.gen {
			return
		}
		if err != nil {
			a.exitSaid = sentence(err.Error())
			logApp("[error] exit: not changed: %v", err)
			if !quiet {
				a.tell("Location not changed", a.exitSaid)
			}
			return
		}
		a.exitSaid = ""
		if out.address != "" {
			if a.exits == nil {
				a.exits = map[string]string{}
			}
			a.exits[out.exit] = out.address
		}
		if a.status != nil {
			st := *a.status
			if st.Me.Exit = out.exit; direct || find {
				st.Me.Exit = ""
			}
			a.status = &st
		}
	})
}

// tendNames brings the names of the other devices, and the networks behind the server, to the service.
func (a *app) tendNames() {
	live := a.update.Link == core.Live
	names, ending, other := newNames(a.status, live, a.vpn)
	networks := newNetworks(a.status, live, a.vpn)
	var ways []string
	if other {
		ways = newWays(a.status, a.vpn)
	}
	if a.telling || !other && networks == nil || time.Now().Before(a.tellNext) {
		return
	}
	a.telling, a.tellNext = true, time.Now().Add(10*time.Second)
	work(a, "names", func() (out wire.Response, err error) {
		if networks != nil {
			out, err = askService(wire.Request{Op: wire.OpNetworks, Networks: networks})
		}
		if other && err == nil {
			out, err = askService(wire.Request{Op: wire.OpNames, Names: names, Ending: ending, Ways: ways})
		}
		return out, err
	}, func(out wire.Response, err error) {
		a.telling = false
		if err != nil {
			a.tellNext = time.Now().Add(time.Minute)
			logApp("[warn] names: %v", err)
		}
		if out.Status != nil {
			a.heard(out.Status)
		}
	})
}

// tendPeers reaches the other devices without the server in between where that works: the server hears that this PC wants it, and the
// service which devices those are (share.go).
func (a *app) tendPeers() {
	step := nextPeersStep(a.status, a.update.Link == core.Live, a.vpn)
	if step == (peersStep{}) || a.peering || time.Now().Before(a.peerNext) {
		return
	}
	a.peering, a.peerNext = true, time.Now().Add(10*time.Second)
	settings, local, peers := a.settings, a.vpn.Local, a.status.Me.Peers
	work(a, "other devices", func() (out wire.Response, err error) {
		if step.Say {
			err = sayPeers(settings, step.On, local)
		}
		if step.Tell && err == nil {
			out, err = askService(wire.Request{Op: wire.OpPeers, Peers: peers})
		}
		return out, err
	}, func(out wire.Response, err error) {
		a.peering = false
		if err != nil {
			a.peerNext = time.Now().Add(time.Minute)
			logApp("[warn] other devices without the server: %v", err)
		} else if step.Say && a.status != nil {
			a.status = saidPeers(a.status, step.On, local)
		}
		if out.Status != nil {
			a.heard(out.Status)
		}
	})
}

// setDirect is the switch for that in the settings. The service keeps the choice. The server hears a no from tendPeers, and a yes here:
// it may have an older no.
func (a *app) setDirect(on bool) {
	if a.vpn == nil {
		return
	}
	settings, local := a.settings, a.vpn.Local
	work(a, "other devices, the switch", func() (out wire.Response, err error) {
		if on {
			if err = sayPeers(settings, true, local); err != nil {
				return out, err
			}
		}
		return askService(wire.Request{Op: wire.OpDirect, On: on})
	}, func(out wire.Response, err error) {
		if err != nil {
			a.tell("Nothing has changed", err.Error())
		} else if on && a.status != nil {
			a.status = saidPeers(a.status, true, local)
		}
		if out.Status != nil {
			a.heard(out.Status)
		}
		a.peerNext = time.Time{}
	})
}

// sayPeers tells the server whether this PC wants to reach its other devices by itself, and where it is on its own network.
func sayPeers(settings core.Settings, on bool, local string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := device(ctx, settings)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	return client.WantDirect(ctx, on, local)
}

// tellLAN tells the server which network this PC offers, "" for none any more.
func tellLAN(settings core.Settings, network, key string, exit bool) (*core.LAN, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := device(ctx, settings)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	return client.ShareLAN(ctx, network, key, exit)
}

// heardLAN keeps the server's answer until it is asked again.
func (a *app) heardLAN(lan *core.LAN) {
	if a.status != nil && lan != nil {
		now := *a.status
		now.Me.LAN = lan
		a.status = &now
	}
}

// setShare is the switch. A network that the server does not take is not offered by this PC either.
func (a *app) setShare(on bool) {
	if a.shareBusy {
		return
	}
	a.shareBusy, a.shareSaid = true, ""
	gen, settings := a.gen, a.settings
	type answer struct {
		now *wire.Status
		lan *core.LAN
	}
	work(a, "share the network", func() (answer, error) {
		out, err := askService(wire.Request{Op: wire.OpShare, On: on})
		if err != nil {
			return answer{now: out.Status}, err
		}
		if !on {
			lan, late := tellLAN(shareLeft(settings, out.Status))
			if late != nil {
				logApp("[warn] share: the server was not told that it ended: %v", late) // tendShare does it later
			}
			return answer{out.Status, lan}, nil
		}
		lan, err := tellLAN(settings, out.Status.Share.Net, out.Status.Share.Key, out.Status.Share.Exit)
		if err != nil {
			if back, no := askService(wire.Request{Op: wire.OpShare}); no == nil {
				out = back
			}
		}
		return answer{out.Status, lan}, err
	}, func(out answer, err error) {
		a.shareBusy, a.shareNext = false, time.Time{}
		if out.now != nil {
			a.heard(out.now)
		}
		if gen == a.gen {
			a.heardLAN(out.lan)
		}
		if err != nil {
			a.tell(vpnName, "The network is not shared. "+sentence(err.Error()))
			return
		}
		a.tendShare()
	})
}

// tendShare brings the server's answer about the network to the service, and to the server what it has missed.
func (a *app) tendShare() {
	if a.shareBusy || a.update.Link != core.Live || a.status == nil || time.Now().Before(a.shareNext) {
		return
	}
	step := nextShareStep(a.status.Me.LAN, a.vpn)
	if step == (shareStep{}) {
		return
	}
	a.shareBusy, a.shareNext = true, time.Now().Add(10*time.Second)
	gen, settings := a.gen, a.settings
	type answer struct {
		now *wire.Status
		lan *core.LAN
	}
	work(a, "shared network", func() (out answer, err error) {
		if step.Offer {
			out.lan, err = tellLAN(settings, step.Net, step.Key, step.Exit)
			return out, err
		}
		told, err := askService(wire.Request{Op: wire.OpShare, On: true, Link: step.Link})
		return answer{now: told.Status}, err
	}, func(out answer, err error) {
		a.shareBusy, a.shareSaid = false, ""
		if err != nil {
			a.shareSaid, a.shareNext = sentence(err.Error()), time.Now().Add(time.Minute)
			logApp("[warn] shared network: %v", err)
		}
		if out.now != nil {
			a.heard(out.now)
		}
		if out.lan != nil && gen == a.gen {
			a.shareNext = time.Time{}
			a.heardLAN(out.lan)
		}
	})
}

// checkUpdate starts the update of the package now. The service does it, as root; this app only hears that it began.
func (a *app) checkUpdate() {
	if a.updating || !linux.Packaged() {
		return
	}
	a.updating, a.updateSaid = true, ""
	work(a, "look for a new version", func() (wire.Response, error) {
		return askService(wire.Request{Op: wire.OpInstall})
	}, func(_ wire.Response, err error) {
		a.updating = false
		a.updateSaid = "Looking for a new version now. A new one installs by itself within a minute. Open the app again after that."
		if err != nil {
			a.updateSaid = sentence(err.Error())
		}
	})
}

func (a *app) checkLeaks() {
	if a.checking {
		return
	}
	a.checking = true
	work(a, "check for leaks", func() (wire.Response, error) { return askService(wire.Request{Op: wire.OpTry}) }, func(out wire.Response, err error) {
		a.checking = false
		if err != nil || out.Leaks == nil {
			a.tell("Check for leaks", "It could not be checked. Try again.")
			return
		}
		l := out.Leaks
		a.leaks = window.LeakInfo{Checked: true, At: time.Now().Unix(), DNS: l.DNS, DNSBlocked: l.DNSBlocked, IPv6Blocked: l.IPv6Blocked,
			Line: LeakLine(out.Status, l.Around, l.DNSBlocked, l.IPv6Blocked, false, false, l.DNS)}
	})
}
