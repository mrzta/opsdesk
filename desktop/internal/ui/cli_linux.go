//go:build linux

package ui

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"wintray/internal/core"
	"wintray/internal/desk/address"
	"wintray/internal/desk/invitation"
	"wintray/internal/vpn/linux"
	"wintray/internal/vpn/wire"
)

// The app in a terminal, for a Linux PC without a screen (cmd/cli, the package for Debian and Ubuntu in packaging/deb). It has the rules of the
// window and its sentences: the same link, the same questions before anything is used up, the same service with the VPN. What the window does
// while it is open, a second service does here all the time (cli_follow_linux.go). It keeps the server's address for the whole PC, so root runs it.

const cliName = "opsdesk-vpn"

// What the program ends with.
const (
	cliDone  = 0
	cliNo    = 1 // it did not work, and stderr says why
	cliUsage = 2
	cliOff   = 3 // status: the VPN is not connected
)

const cliHelp = `OpsDesk VPN %s, in a terminal. It connects this PC to your own OpsDesk VPN server.

  sudo opsdesk-vpn join [LINK]            connect with the link of an invitation; without one it asks for it
  sudo opsdesk-vpn signin SERVER [NAME]   connect with a name and a password instead
       opsdesk-vpn status [--json]        what the VPN does now; ends with 3 when it is not connected
  sudo opsdesk-vpn up                     connect again
  sudo opsdesk-vpn down                   disconnect: after it nothing is protected
  sudo opsdesk-vpn exit [NAME|server]     where the internet goes out, or the choices
  sudo opsdesk-vpn kill-switch on|off     reach nothing but the VPN, also not the devices at home
  sudo opsdesk-vpn dns-protection on|off  ask for names only inside the VPN
  sudo opsdesk-vpn leaks                  try to get past the VPN
  opsdesk-vpn list                        this PC and your other devices: their addresses and names
  sudo opsdesk-vpn names allow            use those names here; asked once, for an ending that is a domain of the internet
  sudo opsdesk-vpn leave                  switch the VPN off and delete this PC's connection
  sudo opsdesk-vpn update [on|off]        install the newest version now; it does that by itself once a day, unless off
       opsdesk-vpn version

  --yes   say yes to every question, for a script

The link of an invitation works once. Leave it out of the command and paste it when asked: then it is not kept in the
history of the terminal. What the VPN part says is in: journalctl -u opsdesk-vpn
`

// deviceServer is the server as this PC asks it about itself, inside the VPN.
type deviceServer interface {
	exitServer
	SetExit(ctx context.Context, exit string) (newConfig bool, address string, err error)
}

type cli struct {
	in     *bufio.Reader
	out    io.Writer
	errs   io.Writer
	there  bool // somebody is at the keyboard and can answer
	root   bool
	yes    bool
	json   bool
	ask    func(wire.Request) (wire.Response, error)
	server func(context.Context, core.Settings) (deviceServer, error)
	secret func(prompt string) (string, error) // what is typed is not shown
	wait   func()
	ready  func() error                           // nil: nothing to look at. What the VPN needs of this PC, before a link is used that works once
	lock   func(wait bool) (free func(), ok bool) // one at a time changes the exit node: this program and the one that follows the server
	upd    *updates                               // nil: something else brings new versions, like the snap store
}

// CLI is the program. args are those after its name.
func CLI(args []string) int {
	data, _ := linux.Place()
	core.Home = filepath.Join(filepath.Dir(data), "config")
	in := bufio.NewReader(os.Stdin)
	c := &cli{in: in, out: os.Stdout, errs: os.Stderr, there: terminal(os.Stdin), root: os.Geteuid() == 0, ask: askService,
		server: func(ctx context.Context, s core.Settings) (deviceServer, error) {
			client, err := device(ctx, s)
			if err != nil {
				return nil, err
			}
			return client, nil
		},
		wait: func() { time.Sleep(time.Second) },
		ready: func() error {
			if err := linux.ResolverThere(); err != nil {
				return errors.New("The VPN needs systemd-resolved, which answers the names on this PC, and it does not answer. Start it again, and then try once more: " +
					"sudo systemctl enable systemd-resolved && sudo systemctl restart systemd-resolved. Does it not start? Why: systemctl status systemd-resolved")
			}
			return nil
		},
		lock: func(wait bool) (func(), bool) {
			return exitLock(filepath.Join(filepath.Dir(data), "run", "exit.lock"), wait)
		},
	}
	if os.Getenv("SNAP") == "" {
		c.upd = debUpdates()
	}
	c.secret = func(prompt string) (string, error) {
		fmt.Fprint(c.errs, prompt)
		defer fmt.Fprintln(c.errs)
		return unseen(int(os.Stdin.Fd()), func() (string, error) { return line(in) })
	}
	return c.run(args)
}

func (c *cli) run(args []string) int {
	var words []string
	for _, a := range args {
		switch {
		case a == "--yes" || a == "-y":
			c.yes = true
		case a == "--json":
			c.json = true
		case a == "--help" || a == "-h":
			words = append([]string{"help"}, words...)
		case a == "--version":
			words = append([]string{"version"}, words...)
		case len(a) > 1 && strings.HasPrefix(a, "-"):
			return c.usage("There is no " + cut(a, 40) + ".")
		default:
			words = append(words, a)
		}
	}
	if len(words) == 0 {
		words = []string{"help"}
	}
	name, rest := words[0], words[1:]
	most := map[string]int{"join": 1, "signin": 2, "exit": 1, "kill-switch": 1, "dns-protection": 1, "names": 1, "list": 0, "devices": 0, "update": 1}
	if len(rest) > most[name] {
		return c.usage("That is too much after " + cut(name, 40) + ".")
	}
	first := ""
	if len(rest) > 0 {
		first = rest[0]
	}
	var err error
	switch name {
	case "help":
		fmt.Fprintf(c.out, cliHelp, core.Version)
	case "version":
		fmt.Fprintln(c.out, vpnName, core.Version)
	case "join":
		err = c.join(first)
	case "signin", "login":
		if first == "" {
			return c.usage("Which server? Like: sudo " + cliName + " signin vpn.example.com anna")
		}
		err = c.signIn(first, strings.Join(rest[1:], ""))
	case "status":
		return c.status()
	case "up", "connect":
		err = c.up()
	case "down", "disconnect":
		err = c.down()
	case "leave", "signout":
		err = c.leave()
	case "exit":
		err = c.exit(first, len(rest) > 0)
	case "kill-switch":
		err = c.protect(wire.OpBlock, first)
	case "dns-protection":
		err = c.protect(wire.OpLeaks, first)
	case "leaks":
		err = c.leaks()
	case "list", "devices":
		if first != "" {
			return c.usage("list takes nothing after it")
		}
		err = c.names("")
	case "names":
		err = c.names(first)
	case "update":
		err = c.update(first)
	case "follow": // the system starts it (packaging/deb)
		err = c.follow()
	default:
		return c.usage("There is no " + cut(name, 40) + ".")
	}
	if err != nil {
		c.problem(err)
		return cliNo
	}
	return cliDone
}

func (c *cli) usage(what string) int {
	fmt.Fprintf(c.errs, "%s All of them: %s help\n", what, cliName)
	return cliUsage
}

// said is a sentence of the window in the words of a terminal.
func said(s string) string {
	return strings.NewReplacer("&&", "&", "Press Cancel.", "Answer no.", "Windows", "Linux", "this app", "this program").Replace(strings.TrimSpace(stripLine(s)))
}

// whole is that as a sentence.
func whole(s string) string {
	if s = said(s); s != "" && !strings.ContainsAny(s[len(s)-1:], ".!?:") {
		s += "."
	}
	return s
}

// stripLine keeps the line breaks of a text of our own, and nothing else that a terminal would act on.
func stripLine(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = stripControl(l)
	}
	return strings.Join(lines, "\n")
}

func (c *cli) say(format string, a ...any) { fmt.Fprintln(c.out, whole(fmt.Sprintf(format, a...))) }

// row is a line of the window's menu, as it is.
func (c *cli) row(indent, text string) {
	if text = said(text); text != "" {
		fmt.Fprintln(c.out, indent+text)
	}
}

func (c *cli) problem(err error) {
	text := whole(err.Error())
	if strings.HasPrefix(text, "The VPN part of this program is not running") {
		text += " Start it: sudo systemctl start " + cliName
	}
	fmt.Fprintln(c.errs, text)
}

var errNotRoot = errors.New("This keeps the VPN of the whole PC, so it needs sudo: put sudo in front of the command")

func (c *cli) needRoot() error {
	if !c.root {
		return errNotRoot
	}
	return nil
}

func line(in *bufio.Reader) (string, error) {
	text, err := in.ReadString('\n')
	if text = strings.TrimSpace(text); text != "" {
		err = nil
	}
	return text, err
}

// typed asks for one line. In a script it is simply read.
func (c *cli) typed(prompt string) string {
	if c.there {
		fmt.Fprint(c.errs, prompt)
	}
	text, _ := line(c.in)
	return text
}

var errStopped = errors.New("Nothing was changed.")

// agree is a question of the window. Without somebody to answer, the answer is no.
func (c *cli) agree(text string) error {
	if c.yes {
		return nil
	}
	fmt.Fprintln(c.errs, whole(text))
	if !c.there {
		return errors.New("Nobody is here to say yes, so nothing was changed. In a script, add --yes when you are sure")
	}
	if answer := strings.ToLower(c.typed("Go on? [y/N] ")); answer != "y" && answer != "yes" {
		return errStopped
	}
	return nil
}

// ---- connecting this PC

// join takes the link of an invitation, as the window does: the server is asked first, which uses nothing up, then the person, and only then
// the link is used.
func (c *cli) join(link string) error {
	if err := c.needRoot(); err != nil {
		return err
	}
	if link == "" || link == "-" {
		link = c.typed("Paste the link of your invitation and press Enter: ")
	}
	l, ok, err := invitation.ReadLink(link)
	switch {
	case err != nil:
		return err
	case !ok && invitation.Is(link):
		server, name, err := invitation.Parse(link)
		if err != nil {
			return err
		}
		return fmt.Errorf("That link only says who and where, and has nothing secret. Paste the link of the invitation itself (https://…/i/…), "+
			"or sign in with the password from its page: sudo %s signin %s %s", cliName, server, name)
	case !ok:
		return errors.New("That is not the link of an invitation. One looks like https://vpn.example.com:8090/i/… and has to be whole")
	}
	if _, err := c.ask(wire.Request{Op: wire.OpStatus}); err != nil { // the link works once: not for nothing
		return err
	}
	if c.ready != nil {
		if err := c.ready(); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	found, pin, err := l.Known(ctx)
	if err != nil {
		return err
	}
	if err := c.agree(joinText(found, l.Origin)); err != nil {
		return err
	}
	if err := c.replace(core.Settings{Address: l.Origin, PinSHA256: pin}); err != nil {
		return err
	}
	j, err := joinWith(ctx, l, found, pin, machineID())
	if j.opened.Password != "" { // a server from before core.Join: it is said only now, also when the rest fails
		fmt.Fprintln(c.out, stripLine(passwordText(l, j.opened)))
	}
	if err != nil {
		return err
	}
	return c.bring(j.conf, j.where)
}

// signIn connects with the name and the password of a person, for who has no link.
func (c *cli) signIn(server, name string) error {
	if err := c.needRoot(); err != nil {
		return err
	}
	if _, ok, _ := invitation.ReadLink(server); ok {
		return errors.New("That is the link of an invitation. Use it with: sudo " + cliName + " join")
	}
	tries, err := address.Candidates(server)
	if err != nil {
		return err
	}
	if _, err := c.ask(wire.Request{Op: wire.OpStatus}); err != nil {
		return err
	}
	at, problem := findOpsDesk(tries)
	if problem != "" {
		return errors.New(problem)
	}
	if name == "" {
		name = c.typed("Name: ")
	}
	var password string
	if c.there {
		password, err = c.secret("Password (it is not shown): ")
	} else {
		password, err = line(c.in)
	}
	if err != nil || strings.TrimSpace(name) == "" || password == "" {
		return errors.New("Type your name and your password.")
	}
	if err := c.replace(core.Settings{Address: at}); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pc, _ := os.Hostname()
	conf, where, err := core.SignIn(ctx, at, strings.TrimSpace(name), password, pc, machineID())
	if err != nil {
		return err
	}
	return c.bring(conf, where)
}

// replace asks before the VPN of another server goes. Of a sign-in only the address is known by then.
func (c *cli) replace(to core.Settings) error {
	now, err := c.ask(wire.Request{Op: wire.OpStatus})
	if err != nil {
		return err
	}
	have, _ := core.LoadSettings()
	if !now.Status.There() || have.Address == to.Address && (to.PinSHA256 == "" || samePin(have.PinSHA256, to.PinSHA256)) {
		return nil
	}
	return c.agree("This PC already has a VPN here, with another server. The new one takes its place.")
}

// bring connects with the settings that the server gave, and waits for the first answer through the VPN.
func (c *cli) bring(conf string, to core.Settings) error {
	s, private, err := wire.ParseConf(conf)
	if err != nil {
		return errors.New("The settings that your server gave are not valid: " + err.Error())
	}
	fmt.Fprintln(c.errs, "Connecting... This can take a minute.")
	res := bring(c.ask, wire.Request{Op: wire.OpImport, Settings: s, PrivateKey: private, Replace: true}, func() {}, c.wait)
	if res.err != nil {
		return errors.New("The VPN did not connect, so nothing was changed. " + sentence(res.err.Error()) + " Is the VPN's UDP port open on the server? What the VPN part tried: journalctl -u " + cliName)
	}
	settings, _ := core.LoadSettings()
	settings.Address, settings.PinSHA256 = to.Address, to.PinSHA256
	if err := core.SaveSettings(settings); err != nil {
		c.problem(errors.New("The VPN works, but the server's address could not be saved, so the exit node can not be chosen here. " + err.Error()))
	}
	c.settle(settings, res.status)
	c.status()
	c.offerNames()
	return nil
}

func (c *cli) exitWork(settings core.Settings) exitWork {
	return exitWork{ask: c.ask, held: func(*wire.Status) {}, server: func(ctx context.Context) (exitServer, error) {
		server, err := c.server(ctx, settings)
		if err != nil {
			return nil, err
		}
		return server, nil
	}}
}

// settle finds out where the internet of this PC goes. The service lets nothing out until it is told.
func (c *cli) settle(settings core.Settings, st *wire.Status) {
	if st == nil || !st.Waiting || settings.Address == "" {
		return
	}
	free, _ := c.lock(true)
	defer free()
	var err error
	for range 4 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		_, _, err = c.exitWork(settings).find(ctx)
		cancel()
		if err == nil {
			return
		}
		c.wait()
	}
	c.problem(errors.New("Nothing goes out yet: your server has not said where the internet of this PC goes. It is asked again every minute. " + sentence(err.Error())))
}

// ---- what it does now

func (c *cli) settings() core.Settings {
	s, _ := core.LoadSettings() // who is not root can not read it, and sees the rest
	return s
}

// status says it in the lines of the window's menu.
func (c *cli) status() int {
	out, err := c.ask(wire.Request{Op: wire.OpStatus})
	if err != nil {
		c.problem(err)
		return cliNo
	}
	st, settings := out.Status, c.settings()
	code := cliOff
	if st != nil && st.Phase == "active" && st.Want && st.Connected {
		code = cliDone
	}
	if c.json {
		name := ""
		if st.There() {
			_, name = c.where(settings, st)
		}
		text, _ := json.MarshalIndent(struct {
			Server string       `json:"server"`
			Name   string       `json:"name,omitempty"` // what the other devices call this PC
			VPN    *wire.Status `json:"vpn"`
		}{strings.TrimPrefix(settings.Address, "https://"), name, st}, "", "  ")
		fmt.Fprintln(c.out, string(text))
		return code
	}
	head, detail := VPNLine(st, time.Now())
	if !st.There() {
		head, detail = "VPN: not set up on this PC", "Connect it with the link of an invitation: sudo "+cliName+" join"
	}
	c.row("", head)
	c.row("  ", detail)
	if !st.There() {
		return code
	}
	if settings.Address != "" {
		fmt.Fprintln(c.out, "Server:", strings.TrimPrefix(settings.Address, "https://"))
	}
	where, name := c.where(settings, st)
	c.row("", where)
	if name != "" {
		c.row("", "This PC: "+name)
	}
	if st.Protection != nil {
		leaks, kill, notes := ProtectionLines(st)
		for _, l := range append([]string{leaks, kill}, notes...) {
			c.row("  ", l)
		}
	}
	if st.NamesAsk != "" {
		c.say("The names of your other devices end in .%s here. To use them: sudo %s names allow", st.NamesAsk, cliName)
	}
	return code
}

// where is the line about the exit node, and what the other devices call this PC. Only the server knows them, and a status does not
// wait long for that.
func (c *cli) where(settings core.Settings, st *wire.Status) (line, name string) {
	if st.OnHold() {
		return ExitLine(&core.Status{Me: core.Me{Device: "this"}}, st), ""
	}
	if settings.Address == "" || !serverThere(st) {
		return "", ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	server, err := c.server(ctx, settings)
	if err != nil {
		return "", ""
	}
	defer server.CloseIdleConnections()
	known, err := server.Check(ctx)
	if err != nil {
		return "", ""
	}
	return ExitLine(known, st), ownName(known)
}

// ownName is what the other devices call this PC, when it is a name that a server can give: one word and the ending.
func ownName(known *core.Status) string {
	if known == nil || known.Me.Host == "" || wire.GoodNames(map[string]string{known.Me.Host: "10.0.0.1"}, known.Me.Ending) != nil {
		return ""
	}
	return known.Me.Host
}

// offerNames is the question about the names of the other devices, right after this PC is connected: nobody has to know that there
// is a command for it. With an ending that only exists in the VPN there is nothing to ask, and the names come by themselves.
func (c *cli) offerNames() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	server, known, vpn, _, err := c.asked(ctx)
	if err != nil {
		return
	}
	server.CloseIdleConnections()
	names, ending, _ := newNames(known, true, vpn)
	if len(names) == 0 || maps.Equal(names, vpn.Names) {
		return
	}
	agreed := false
	if public, err := wire.Ending(ending); err != nil {
		return
	} else if public {
		if !c.there || c.yes { // a yes to the VPN is not a yes to this
			c.say("The names of your other devices end in .%s. To use them here: sudo %s names allow", ending, cliName)
			return
		}
		fmt.Fprintln(c.errs, whole(fmt.Sprintf("Your other devices have names that end in .%s, and this PC can call them by those. "+
			"That is a domain of the internet, so say yes only when it is yours, or of who runs your server", ending)))
		if answer := strings.ToLower(c.typed("Use those names here? [y/N] ")); answer != "y" && answer != "yes" {
			c.say("Then not. Later: sudo %s names allow", cliName)
			return
		}
		agreed = true
	}
	if _, err := c.ask(wire.Request{Op: wire.OpNames, Names: names, Ending: ending, Widen: agreed}); err != nil {
		c.problem(err)
		return
	}
	c.say("This PC now knows your other devices by their names: %s", strings.Join(someNames(names), ", "))
}

// someNames are a few of them, to show how they look.
func someNames(names map[string]string) []string {
	all := slices.Sorted(maps.Keys(names))
	if len(all) > 3 {
		all = append(all[:3], fmt.Sprintf("and %d more", len(all)-3))
	}
	for i := range all {
		all[i] = stripControl(all[i])
	}
	return all
}

func (c *cli) up() error {
	now, err := c.ask(wire.Request{Op: wire.OpUp})
	if err != nil {
		return err
	}
	fmt.Fprintln(c.errs, "Connecting... This can take a minute.")
	for end := time.Now().Add(40 * time.Second); err == nil && !serverThere(now.Status) && time.Now().Before(end); now, err = c.ask(wire.Request{Op: wire.OpStatus}) {
		c.wait()
	}
	c.settle(c.settings(), now.Status)
	if c.status() != cliDone {
		return errors.New("The VPN is not there yet. It keeps trying by itself")
	}
	return nil
}

func (c *cli) down() error {
	if _, err := c.ask(wire.Request{Op: wire.OpDown}); err != nil {
		return err
	}
	c.say("The VPN is disconnected. Nothing is protected now")
	return nil
}

// leave is Sign out of the window.
func (c *cli) leave() error {
	if err := c.needRoot(); err != nil {
		return err
	}
	if err := c.agree("The VPN is switched off, and this PC's connection is deleted. To connect again you need a new invitation, or the server, your name and your password."); err != nil {
		return err
	}
	if _, err := c.ask(wire.Request{Op: wire.OpForget}); err != nil {
		return errors.New("The VPN could not be switched off, so nothing was deleted. " + err.Error())
	}
	if err := core.SaveSettings(core.Settings{}); err != nil {
		return err
	}
	c.say("This PC has no VPN here any more")
	return nil
}

// ---- protection

func (c *cli) protect(op, to string) error {
	now, err := c.ask(wire.Request{Op: wire.OpStatus})
	if err != nil {
		return err
	}
	st := now.Status
	if !st.There() || st.Protection == nil {
		return errors.New("This PC has no VPN here yet")
	}
	switch to {
	case "":
	case "on", "off":
		on := to == "on"
		switch {
		case op == wire.OpLeaks && !on && st.Exit != "":
			return errors.New("DNS leak protection stays on: while this PC connects straight to an exit node, names are only asked there")
		case op == wire.OpBlock && on && !st.Protection.Kill:
			if err := c.agree(KillPrompt(st.Protection)); err != nil {
				return err
			}
		}
		if now, err = c.ask(wire.Request{Op: op, On: on}); err != nil {
			return err
		}
		st = now.Status
	default:
		return errors.New("Say on or off")
	}
	leaks, kill, notes := ProtectionLines(st)
	if op == wire.OpLeaks {
		kill = leaks
	}
	for _, l := range append([]string{kill}, notes...) {
		c.row("", l)
	}
	return nil
}

func (c *cli) leaks() error {
	out, err := c.ask(wire.Request{Op: wire.OpTry})
	if err != nil || out.Leaks == nil {
		return errors.Join(errors.New("It could not be checked. Try again."), err)
	}
	l := out.Leaks
	c.say("%s", LeakLine(out.Status, l.Around, l.DNSBlocked, l.IPv6Blocked, false, false, l.DNS))
	return nil
}

// ---- the exit node and the names

// asked is the server's own word about this PC, with the service's.
func (c *cli) asked(ctx context.Context) (deviceServer, *core.Status, *wire.Status, core.Settings, error) {
	settings := c.settings()
	now, err := c.ask(wire.Request{Op: wire.OpStatus})
	switch {
	case err != nil:
		return nil, nil, nil, settings, err
	case !now.Status.There() || settings.Address == "":
		return nil, nil, nil, settings, errors.New("This PC has no VPN here yet")
	case !now.Status.Want:
		return nil, nil, nil, settings, errors.New("The VPN is disconnected, and your server is only asked through it. First: sudo " + cliName + " up")
	}
	server, err := c.server(ctx, settings)
	if err != nil {
		return nil, nil, nil, settings, err
	}
	known, err := server.Check(ctx)
	if err != nil {
		server.CloseIdleConnections()
		return nil, nil, nil, settings, err
	}
	return server, known, now.Status, settings, nil
}

// exit shows where the internet goes out, or changes it. "server" and "none" are no exit node.
func (c *cli) exit(to string, change bool) error {
	if err := c.needRoot(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	server, known, vpn, settings, err := c.asked(ctx)
	if err != nil {
		return err
	}
	defer server.CloseIdleConnections()
	if !change {
		c.row("", ExitLine(known, vpn))
		choices, why := ExitChoices(withOwnExit(known, vpn), true)
		for _, one := range choices {
			name := one.Name
			if name == "" {
				name = "server"
			}
			mark := "  "
			if one.Current {
				mark = "✓ "
			}
			fmt.Fprintln(c.out, mark+stripControl(name))
		}
		if why != "" {
			c.say("It can not be chosen here: %s", why)
		}
		return nil
	}
	if why := core.ExitWhy(known, true); why != "" {
		return errors.New("The exit node can not be chosen here: " + why)
	}
	exit := ""
	if lower := strings.ToLower(to); lower != "server" && lower != "none" {
		at := slices.IndexFunc(known.Me.Choices, func(name string) bool { return strings.EqualFold(name, to) })
		if at < 0 {
			return errors.New("Your server has no exit node with that name. The choices: sudo " + cliName + " exit")
		}
		exit = known.Me.Choices[at]
	}
	free, _ := c.lock(true)
	defer free()
	address := ""
	if exit != "" && slices.Contains(known.Me.Direct, exit) {
		_, err = c.exitWork(settings).connect(ctx, exit)
	} else if _, address, err = server.SetExit(ctx, exit); err == nil && (vpn.Exit != "" || vpn.Waiting) {
		_, err = c.ask(wire.Request{Op: wire.OpExit})
	}
	if err != nil {
		return errors.New("The exit node was not changed. " + err.Error())
	}
	c.say("%s", ExitNews(exit, address))
	return nil
}

// names shows what the other devices are called here. allow is the yes to their ending, which the service wants once.
func (c *cli) names(what string) error {
	switch what {
	case "":
		now, err := c.ask(wire.Request{Op: wire.OpStatus})
		if err != nil {
			return err
		}
		st := now.Status
		if st == nil {
			return nil
		}
		// This PC first: what the others call it, which only the server knows.
		if st.There() {
			if _, own := c.where(c.settings(), st); own != "" {
				c.row("", "This PC: "+own)
			}
		}
		all := make([]string, 0, len(st.Names))
		for name, address := range st.Names {
			all = append(all, wire.HostsLine(fmt.Sprintf("%-15s", stripControl(address)), stripControl(name), ""))
		}
		sort.Strings(all)
		for _, l := range all {
			fmt.Fprintln(c.out, l)
		}
		switch {
		case st.NamesAsk != "":
			c.say("The names of your other devices end in .%s, and this PC does not use them yet. To use them: sudo %s names allow", st.NamesAsk, cliName)
		case st.NamesProblem != "":
			c.say("%s", st.NamesProblem)
		case len(all) == 0:
			c.say("There are no names of other devices here")
		}
		return nil
	case "allow":
	default:
		return errors.New("Say allow, or nothing")
	}
	if err := c.needRoot(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	server, known, vpn, _, err := c.asked(ctx)
	if err != nil {
		return err
	}
	server.CloseIdleConnections()
	names, ending, _ := newNames(known, true, vpn)
	if len(names) == 0 {
		return errors.New("Your server gives no names of other devices")
	}
	if _, err := c.ask(wire.Request{Op: wire.OpNames, Names: names, Ending: ending, Widen: true}); err != nil {
		return err
	}
	c.say("This PC now knows your other devices by their names, which end in .%s", ending)
	return nil
}

// ---- the terminal

func terminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// unseen reads while the terminal does not show what is typed, and puts it back as it was, also when the person stops the program.
func unseen(fd int, read func() (string, error)) (string, error) {
	was, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return read()
	}
	quiet := *was
	quiet.Lflag &^= unix.ECHO
	stop, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(stop, unix.SIGINT, unix.SIGTERM)
	go func() {
		select {
		case <-stop:
			_ = unix.IoctlSetTermios(fd, unix.TCSETS, was)
			os.Exit(130)
		case <-done:
		}
	}()
	defer func() {
		signal.Stop(stop)
		close(done)
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, was)
	}()
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
		return "", errors.New("The terminal would show your password, so it was not asked.")
	}
	return read()
}

// exitLock is held by who changes the exit node. Two at once would each make a key, and the server would know the wrong one.
func exitLock(path string, wait bool) (free func(), ok bool) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}, true // then it goes without: who is not root changes nothing here anyway
	}
	how := unix.LOCK_EX
	if !wait {
		how |= unix.LOCK_NB
	}
	for {
		if err = unix.Flock(int(f.Fd()), how); err != unix.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return func() {}, false
	}
	return func() { f.Close() }, true
}
