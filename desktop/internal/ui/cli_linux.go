//go:build linux

package ui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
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

const cliHelp = `OpsDesk VPN %s

USAGE
  opsdesk-vpn <command> [flags]

COMMANDS
  up          connect; the first time it asks for the link of your invitation
  down        disconnect
  status      this PC and your other devices
  ip          the address of this PC in the VPN
  ping        ping another device by its name
  exit-node   list the exit nodes
  set         change a setting: --exit-node=NAME, --direct, --advertise-exit-node, --advertise-routes, --auto-update
  update      install the newest version now
  logout      disconnect and delete this PC's connection
  version

  login SERVER [NAME]      connect with a name and a password, without an invitation
  kill-switch on|off       reach nothing but the VPN, also not the devices at home
  dns-protection on|off    ask for names only inside the VPN
  leaks                    try to get past the VPN

FLAGS
  --exit-node=NAME   with up or set: where the internet goes out; empty for your server
  --advertise-routes with up or set: your other devices reach the network this PC is on (its LAN), once the
                     owner of the server allowed it on the server's page; =false ends it
  --direct=false     with up or set: reach your other devices through the server only. Without this they are reached
                     without the server in between where the routers on both sides allow it
  --advertise-exit-node  with up or set: the internet of your other devices can leave from this PC, once the
                     owner of the server allowed it; =false ends it
  --json             with status
  --yes              say yes to every question, for a script

Commands that change something need sudo. The log: journalctl -u opsdesk-vpn
`

// deviceServer is the server as this PC asks it about itself, inside the VPN.
type deviceServer interface {
	exitServer
	SetExit(ctx context.Context, exit string) (newConfig bool, address string, err error)
	ShareLAN(ctx context.Context, network, publicKey string, exit bool) (*core.LAN, error)
	WantDirect(ctx context.Context, on bool, local string) error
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
	flags  map[string]string                      // --exit-node=NAME and the like
	local  func() []netip.Prefix                  // nil: the addresses of this PC's network cards
	ping   func(address string) error             // nil: the ping of the system
}

// CLI is the program. args are those after its name.
func CLI(args []string) int {
	data, _ := linux.Place()
	core.Home = filepath.Join(filepath.Dir(data), "config")
	if os.Geteuid() == 0 && adopt(windowSettings()) {
		logApp("the server is the one of the app with a window that was here before")
	}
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
	c.flags = nil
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
		case strings.HasPrefix(a, "--exit-node=") || a == "--auto-update" || strings.HasPrefix(a, "--auto-update=") ||
			a == "--advertise-routes" || strings.HasPrefix(a, "--advertise-routes=") ||
			a == "--advertise-exit-node" || strings.HasPrefix(a, "--advertise-exit-node=") || a == "--direct" || strings.HasPrefix(a, "--direct="):
			key, value, _ := strings.Cut(strings.TrimPrefix(a, "--"), "=")
			if c.flags == nil {
				c.flags = map[string]string{}
			}
			c.flags[key] = value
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
	most := map[string]int{"join": 1, "signin": 2, "login": 2, "exit": 1, "exit-node": 1, "kill-switch": 1, "dns-protection": 1, "names": 1, "update": 1,
		"up": 1, "ping": 1}
	if len(c.flags) > 0 && name != "up" && name != "set" {
		return c.usage("Flags like --exit-node and --advertise-routes go with up or set.")
	}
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
	case "status", "list", "devices":
		return c.status()
	case "up", "connect":
		err = c.up(first)
	case "set":
		err = c.set()
	case "ip":
		err = c.ip()
	case "ping":
		if first == "" {
			return c.usage("Which device? Like: " + cliName + " ping nas")
		}
		err = c.pingName(first)
	case "exit-node":
		if first != "" && first != "list" {
			return c.usage("To choose one: sudo " + cliName + " set --exit-node=" + cut(first, 40))
		}
		err = c.exit("", false)
	case "down", "disconnect":
		err = c.down()
	case "leave", "signout", "logout":
		err = c.leave()
	case "exit":
		err = c.exit(first, len(rest) > 0)
	case "kill-switch":
		err = c.protect(wire.OpBlock, first)
	case "dns-protection":
		err = c.protect(wire.OpLeaks, first)
	case "leaks":
		err = c.leaks()
	case "names": // from before the names came by themselves
		if first == "allow" {
			c.say("The names of your other devices are used here by themselves now")
			break
		}
		return c.status()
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
	fmt.Fprintln(c.errs, "Connecting...")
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
	c.takeNames()
	c.status()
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

// known is what the server says about this PC and the others. nil: it is not in reach, or who asks may not read where it is.
// A status does not wait long for it.
func (c *cli) known(settings core.Settings, st *wire.Status) *core.Status {
	if settings.Address == "" || !serverThere(st) || st.OnHold() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	server, err := c.server(ctx, settings)
	if err != nil {
		return nil
	}
	defer server.CloseIdleConnections()
	known, err := server.Check(ctx)
	if err != nil {
		return nil
	}
	return known
}

// ownName is what the other devices call this PC, when it is a name that a server can give: one word and the ending.
func ownName(known *core.Status) string {
	if known == nil || known.Me.Host == "" || wire.GoodNames(map[string]string{known.Me.Host: "10.0.0.1"}, known.Me.Ending) != nil {
		return ""
	}
	return known.Me.Host
}

// takeNames brings the names of the other devices at once. What follows the server does it too, some seconds later.
func (c *cli) takeNames() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	server, known, vpn, _, err := c.asked(ctx)
	if err != nil {
		return
	}
	server.CloseIdleConnections()
	if names, ending, _ := newNames(known, true, vpn); len(names) > 0 && !maps.Equal(names, vpn.Names) {
		_, _ = c.ask(wire.Request{Op: wire.OpNames, Names: names, Ending: ending})
	}
}

// up connects. On a PC that has no connection yet it asks for the link of an invitation, or takes the one after it.
func (c *cli) up(link string) error {
	now, err := c.ask(wire.Request{Op: wire.OpStatus})
	if err != nil {
		return err
	}
	if !now.Status.There() {
		if err := c.join(link); err != nil {
			return err
		}
		return c.set()
	}
	if link != "" {
		return errors.New("This PC is connected to a server already. For another one, first: sudo " + cliName + " logout")
	}
	if now, err = c.ask(wire.Request{Op: wire.OpUp}); err != nil {
		return err
	}
	if !serverThere(now.Status) {
		fmt.Fprintln(c.errs, "Connecting...")
	}
	for end := time.Now().Add(40 * time.Second); err == nil && !serverThere(now.Status) && time.Now().Before(end); now, err = c.ask(wire.Request{Op: wire.OpStatus}) {
		c.wait()
	}
	c.settle(c.settings(), now.Status)
	if !serverThere(now.Status) {
		return errors.New("Not connected yet. It keeps trying by itself")
	}
	return c.set()
}

// share offers the network that this PC is on to the person's other devices, or this PC as an exit node, or ends that. The service
// chooses the network and makes the key; the server's owner allows it on the server's page; what follows the server
// (cli_follow_linux.go) brings the answer.
func (c *cli) share(op string, on bool) error {
	if err := c.needRoot(); err != nil {
		return err
	}
	settings := c.settings()
	if settings.Address == "" {
		return errors.New("This PC is not connected to a server yet: sudo " + cliName + " up")
	}
	what := map[string]string{wire.OpShare: "its network", wire.OpExitNode: "to be an exit node"}[op]
	before, _ := c.ask(wire.Request{Op: wire.OpStatus})
	out, err := c.ask(wire.Request{Op: op, On: on})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var lan *core.LAN
	server, err := c.server(ctx, settings)
	if err == nil {
		defer server.CloseIdleConnections()
		lan, err = server.ShareLAN(shareNow(ctx, out.Status))
	}
	switch {
	case err != nil && on:
		// What the server does not know of is not offered here either.
		was := before.Status != nil && before.Status.Share != nil && (op == wire.OpExitNode && before.Status.Share.Exit || op == wire.OpShare && before.Status.Share.Net != "")
		if !was {
			_, _ = c.ask(wire.Request{Op: op})
		}
		return errors.New("This PC does not offer " + what + ". " + sentence(err.Error()))
	case err != nil:
		logApp("[warn] share: the server was not told that it ended: %v", err) // what follows the server tells it later
		fallthrough
	case !on:
		c.say("This PC no longer offers %s", what)
		return nil
	}
	state, of := lan.State, "its network "+lan.Net
	if op == wire.OpExitNode {
		state, of = lan.Exit, "to be an exit node"
	}
	switch state {
	case "on":
		c.say("This PC offers %s, and the owner of the server allowed it", of)
	case "refused":
		c.say("This PC offers %s, but the owner of the server said no on the server's page", of)
	default:
		c.say("This PC offers %s. The owner of the server allows it on the server's page. It then works by itself", of)
	}
	return nil
}

// direct says to the server that this PC wants to reach its other devices without the server in between, or no longer. The server
// then names the devices that want the same, and what follows the server brings them to the service.
func (c *cli) direct(on bool) error {
	if err := c.needRoot(); err != nil {
		return err
	}
	settings := c.settings()
	if settings.Address == "" {
		return errors.New("This PC is not connected to a server yet: sudo " + cliName + " up")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	server, err := c.server(ctx, settings)
	if err != nil {
		return err
	}
	defer server.CloseIdleConnections()
	local := ""
	if out, err := c.ask(wire.Request{Op: wire.OpStatus}); err == nil && out.Status != nil {
		local = out.Status.Local
	}
	if !on { // here at once. The server hears it too, or later from the part that follows it
		if _, err := c.ask(wire.Request{Op: wire.OpDirect}); err != nil {
			return err
		}
		c.say("This PC reaches your other devices through your server only")
		_ = server.WantDirect(ctx, false, local)
		return nil
	}
	if err := server.WantDirect(ctx, true, local); err != nil {
		return err
	}
	if _, err := c.ask(wire.Request{Op: wire.OpDirect, On: true}); err != nil {
		return err
	}
	c.say("This PC reaches your other devices without the server in between where that works. %s status says which ones", cliName)
	return nil
}

// shareNow is all that this PC offers, as the service has it.
func shareNow(ctx context.Context, st *wire.Status) (context.Context, string, string, bool) {
	if st == nil || st.Share == nil {
		return ctx, "", "", false
	}
	return ctx, st.Share.Net, st.Share.Key, st.Share.Exit
}

// set is what the flags say: --exit-node=NAME, and empty for the server itself; the others are switches, with =false for not.
func (c *cli) set() error {
	if routes, there := c.flags["advertise-routes"]; there {
		on, good := map[string]bool{"": true, "true": true, "false": false}[routes]
		if !good {
			return errors.New("--advertise-routes or --advertise-routes=false. The network is the one this PC is on.")
		}
		if err := c.share(wire.OpShare, on); err != nil {
			return err
		}
	}
	if direct, there := c.flags["direct"]; there {
		on, good := map[string]bool{"": true, "true": true, "false": false}[direct]
		if !good {
			return errors.New("--direct or --direct=false")
		}
		if err := c.direct(on); err != nil {
			return err
		}
	}
	if node, there := c.flags["advertise-exit-node"]; there {
		on, good := map[string]bool{"": true, "true": true, "false": false}[node]
		if !good {
			return errors.New("--advertise-exit-node or --advertise-exit-node=false")
		}
		if err := c.share(wire.OpExitNode, on); err != nil {
			return err
		}
	}
	if node, there := c.flags["exit-node"]; there {
		if node == "" {
			node = "server"
		}
		if err := c.exit(node, true); err != nil {
			return err
		}
	}
	if auto, there := c.flags["auto-update"]; there {
		to, good := map[string]string{"": "on", "true": "on", "false": "off"}[auto]
		if !good {
			return errors.New("--auto-update or --auto-update=false")
		}
		return c.update(to)
	}
	return nil
}

func (c *cli) down() error {
	if _, err := c.ask(wire.Request{Op: wire.OpDown}); err != nil {
		return err
	}
	c.say("Disconnected")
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
	c.say("Logged out")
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
		choices, why := ExitChoices(withOwnExit(known, vpn), true)
		var rows [][]string
		for _, one := range choices {
			name, state := one.Name, "-"
			if name == "" {
				name = "server"
			}
			if one.Current {
				state = "selected"
			}
			rows = append(rows, []string{stripControl(name), state})
		}
		c.table(rows)
		if why != "" {
			c.say("# It can not be chosen here: %s", why)
		} else {
			fmt.Fprintf(c.out, "\n# To use one: sudo %s set --exit-node=NAME\n", cliName)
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
			return errors.New("Your server has no exit node with that name. The choices: sudo " + cliName + " exit-node list")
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
