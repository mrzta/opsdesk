//go:build linux

// Demo shows the window without a VPN: it plays the app, with made-up data, through the app's own view and action check.
// It is also what the snap starts until there is a VPN service for Linux, so it says on every page that nothing is protected.
// Build both, then run: opsdesk-demo [-state connected|off|connecting|blocked|login|ask|bare] [window program or opsdesk:// link]
package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"wintray/internal/core"
	"wintray/internal/desk/address"
	"wintray/internal/desk/invitation"
	"wintray/internal/desk/probe"
	"wintray/internal/vpn/wire"
	"wintray/internal/window"
)

type demo struct {
	link invitation.Link // that the person was asked about, and the certificate of its server
	pin  string

	mu  sync.Mutex
	in  window.Input
	out io.Writer
}

func main() {
	state := flag.String("state", "connected", "connected, off, connecting, blocked, login, ask or bare")
	flag.Parse()
	self, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	link, program := flag.Arg(0), ""
	if _, web, _ := invitation.ReadLink(link); link != "" && !web && !invitation.Is(link) {
		link, program = "", link
	}
	home := cmp.Or(os.Getenv("SNAP_USER_DATA"), os.Getenv("XDG_RUNTIME_DIR"), os.TempDir())
	calls, err := only(filepath.Join(home, "opsdesk-demo.sock"), call{Link: link, Token: cmp.Or(os.Getenv("XDG_ACTIVATION_TOKEN"), os.Getenv("DESKTOP_STARTUP_ID"))})
	if err != nil {
		log.Fatal(err)
	} else if calls == nil {
		fmt.Println("it is open already")
		return
	}
	defer calls.Close()
	program = cmp.Or(program, filepath.Join(filepath.Dir(self), "opsdesk-window"))
	cmd := exec.Command(program, filepath.Join(home, "opsdesk-demo-window"))
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		log.Fatal(err)
	}
	said, err := cmd.StdoutPipe()
	if err != nil {
		log.Fatal(err)
	}
	d := &demo{in: sample(), out: in}
	d.start(*state)
	if err := cmd.Start(); err != nil {
		log.Fatal(err)
	}
	d.change(func(in *window.Input) { d.invited(in, link) })
	go d.answer(calls)
	go func() {
		for range time.Tick(time.Second) {
			d.change(func(in *window.Input) {
				if in.VPN != nil && in.VPN.Connected {
					in.VPN.Rx += 700 << 10
					in.VPN.Tx += 90 << 10
				}
			})
		}
	}()
	lines := bufio.NewScanner(said)
	for lines.Scan() {
		if lines.Text() == "window 1" {
			fmt.Println("the window is there")
			continue
		}
		a, err := window.ParseAction(lines.Text())
		if err != nil {
			fmt.Println("refused:", err)
			continue
		}
		fmt.Printf("action %s on=%t exit=%q button=%q\n", a.Name, a.On, a.Exit, a.Button) // never the password or the code
		d.act(a)
	}
	if err := cmd.Wait(); err != nil {
		log.Fatal(err)
	}
}

func sample() window.Input {
	return window.Input{
		PCName: "ubuntu-pc", Settings: core.Settings{Address: "https://vpn.example.com"}, Update: core.Update{Link: core.Live},
		Status: &core.Status{Version: "4.8.1", ServerName: "home-server", Health: core.Health{State: "ok"}, Me: core.Me{
			Device: "ubuntu-pc", Scope: "manage", CanSetExit: true, Choices: []string{"London", "Amsterdam", "New York"}, Direct: []string{"London"},
			Ending: "internal", LAN: &core.LAN{State: "off"}, Names: []core.Name{
				{Name: "lenovo.internal", Address: "10.8.0.4", Device: "Lenovo"}, {Name: "phone.internal", Address: "10.8.0.5", Device: "Phone"}},
		}},
		VPN: &wire.Status{Phase: "active", Want: true, Connected: true, Handshake: 1, Rx: 3 << 30, Tx: 240 << 20, Server: "vpn.example.com:51820",
			LAN: "192.168.1.0/24", Protection: &wire.Protection{DNS: true, DNSHeld: true, IPv6Held: true, Servers: []string{"10.8.0.1"}}},
		VPNInstalled: true, Payload: true, HasToken: true, Seen: true, StartupEnabled: true, ConnectedSince: time.Now().Add(-134 * time.Minute).Unix(),
	}
}

func (d *demo) start(state string) {
	switch state {
	case "connected":
	case "off":
		d.in.VPN.Want, d.in.VPN.Connected = false, false
	case "connecting":
		d.in.VPN.Connected = false
	case "blocked":
		d.in.VPN.Connected, d.in.VPN.Protection.Kill, d.in.VPN.Protection.Blocking = false, true, true
	case "login":
		d.in = window.Input{PCName: "ubuntu-pc", Payload: true, Seen: true}
	case "ask":
		d.in.Ask = &window.AskView{Heading: "Send more through the VPN?", Text: "Your server now wants to carry all traffic of this PC.",
			Steps:    []window.AskStep{{Text: "Server found", State: "done", Mark: "✓"}, {Text: "Your answer", State: "now", Mark: "•"}},
			Switches: []window.AskSwitch{{Button: "kill", Text: "Close the home network too", Note: "Printers and other devices at home are out of reach."}},
			Main:     "Allow", Second: "Not Now", Careful: true}
	case "bare": // the window has to say it itself
		d.out = io.Discard
	default:
		log.Fatalf("there is no state %q", state)
	}
}

// change changes the made-up state and shows it.
func (d *demo) change(f func(*window.Input)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(&d.in)
	line, err := json.Marshal(preview(window.BuildView(d.in)))
	if err != nil {
		log.Fatal(err)
	}
	_, _ = d.out.Write(append(line, '\n'))
}

// preview takes back every word that could make somebody think that this is a VPN.
func preview(v window.View) window.View {
	const title, text = "Preview, no VPN", "Everything here is made up. This version makes no connection and protects nothing."
	v.VPN.Seen = "Your normal address"
	v.VPN.Title, v.VPN.Line = title+": "+v.VPN.Title, text
	if v.VPN.Tone == "ok" {
		v.VPN.Title, v.VPN.Tone = title, "warn"
	}
	v.Prot.Short, v.Prot.Always = "None, this is a preview", text
	v.App.Off, v.App.Text, v.App.News = "this is a preview", text, false
	v.Setting.UpdaterOff = v.App.Off
	if v.Leaks.Checked {
		v.Leaks.Title, v.Leaks.Line, v.Leaks.Tone = "Nothing was checked", text, "warn"
	}
	if v.Login != nil {
		v.Login.Problem = strings.TrimSpace(v.Login.Problem + " " + title + ". Do not type a real password: it goes nowhere.")
	}
	if v.Ask != nil {
		ask := *v.Ask
		ask.Problem = title + ". " + text
		v.Ask = &ask
	}
	return v
}

func (d *demo) soon(f func(*window.Input)) {
	time.AfterFunc(1500*time.Millisecond, func() { d.change(f) })
}

// call is what a second start tells the app that is open already.
type call struct{ Link, Token string }

// only listens for other starts. It gives nil when the app is open already, and then tells it c.
func only(path string, c call) (net.Listener, error) {
	if to, err := net.DialTimeout("unix", path, time.Second); err == nil {
		defer to.Close()
		return nil, json.NewEncoder(to).Encode(c)
	}
	_ = os.Remove(path) // of one that crashed
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, 0o600)
}

var token = regexp.MustCompile(`^[\x21-\x7e]{0,200}$`)

func (d *demo) answer(calls net.Listener) {
	for {
		from, err := calls.Accept()
		if err != nil {
			return
		}
		var c call
		_ = from.SetDeadline(time.Now().Add(2 * time.Second))
		err = json.NewDecoder(io.LimitReader(from, 4096)).Decode(&c)
		from.Close()
		if err != nil || !token.MatchString(c.Token) {
			continue
		}
		d.change(func(in *window.Input) {
			d.invited(in, c.Link)
			_, _ = fmt.Fprintln(d.out, strings.TrimSpace("show "+c.Token))
		})
	}
}

// invited opens the login page with what the link of an invitation says. An opsdesk:// link only fills in; the one-time link itself is
// looked at, which does not use it up. This preview never uses one up: without a VPN behind it, that would be a waste.
func (d *demo) invited(in *window.Input, link string) {
	if link == "" {
		return
	}
	in.Login = window.Login{Open: true}
	if l, web, err := invitation.ReadLink(link); web {
		if err != nil {
			in.Login.Problem = err.Error()
			return
		}
		in.Login.Busy = true
		go d.look(l, "")
		return
	}
	server, name, err := invitation.Parse(link)
	if err != nil {
		in.Login.Problem = err.Error()
		return
	}
	fmt.Printf("invitation server=%q name=%q\n", server, name)
	in.Login.Server, in.Login.Name = server, name
	in.Login.Note = "From an invitation, for " + name + ". Go on only if you know this server. The password is on the page of the invitation."
}

func (d *demo) look(l invitation.Link, pin string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	host := strings.TrimPrefix(l.Origin, "https://")
	found, err := l.Look(ctx, pin)
	own := ""
	if errors.Is(err, invitation.ErrCertificate) && pin == "" {
		own = probe.Fingerprint(ctx, l.Origin)
	}
	fmt.Printf("invitation at %s: person=%q device=%q err=%v\n", host, found.Person, found.Device, err) // never the link: it is a key
	d.change(func(in *window.Input) {
		if !in.Login.Busy {
			return // the person went back
		}
		in.Login.Busy = false
		switch {
		case own != "":
			d.link, d.pin = l, own
			in.Box = &window.BoxView{ID: "certificate", Title: "Is this your server?", Yes: "Continue", No: "Cancel", Careful: true,
				Text: host + " made its own certificate, as new OpsDesk servers do, so nobody else vouches for it. Continue only if the invitation came from " +
					"somebody you trust, and not on a strange Wi-Fi.\n\nSHA-256: " + own}
		case err != nil:
			in.Login.Problem = strings.ToUpper(err.Error()[:1]) + err.Error()[1:]
		default:
			in.Box = &window.BoxView{ID: "invitation", Title: "The invitation works", No: "Close", Text: "It is for " + cmp.Or(found.Person, found.Device) + ", on " + host +
				". This preview can not join a VPN yet, so the link was not used up. Keep it."}
		}
	})
}

func (d *demo) act(a window.Action) {
	d.change(func(in *window.Input) {
		switch a.Name {
		case "connect":
			in.VPN.Want, in.VPN.Connected = true, false
			d.soon(func(in *window.Input) { in.VPN.Connected, in.ConnectedSince = in.VPN.Want, time.Now().Unix() })
		case "disconnect":
			in.VPN.Want, in.VPN.Connected = false, false
		case "choose_exit":
			in.Status.Me.Exit = a.Exit
		case "set_dns":
			in.VPN.Protection.DNS = a.On
		case "set_kill":
			in.VPN.Protection.Kill = a.On
		case "set_share":
			in.VPN.Share, in.Status.Me.LAN = nil, &core.LAN{State: "off"}
			if a.On {
				in.VPN.Share, in.Status.Me.LAN = &wire.ShareStatus{Net: in.VPN.LAN}, &core.LAN{State: "asked", Net: in.VPN.LAN}
			}
		case "set_startup":
			in.StartupEnabled = a.On
		case "set_auto_update":
			in.Settings.NoAutoUpdate = !a.On
		case "check_leaks":
			in.CheckingLeaks = true
			d.soon(func(in *window.Input) {
				in.CheckingLeaks = false
				in.Leaks = window.LeakInfo{Checked: true, At: time.Now().Unix(), Line: "No leak found.", DNS: "10.8.0.1", IPv6Blocked: true, DNSBlocked: true}
			})
		case "check_app_updates":
			in.AppUpdate = window.AppUpdate{Checking: true}
			d.soon(func(in *window.Input) { in.AppUpdate = window.AppUpdate{Said: "This is the newest version."} })
		case "open_app", "import_conf", "new_token":
			in.Box = &window.BoxView{ID: a.Name, Title: "Not in this preview", Text: "There is no server behind the preview, so this does nothing yet.", No: "Close"}
		case "about", "disconnect_all":
			in.Box = &window.BoxView{ID: a.Name, Title: "OpsDesk VPN", Text: "This is the demo of the window. There is no VPN behind it.", No: "Close"}
			if a.Name == "disconnect_all" {
				in.Box = &window.BoxView{ID: a.Name, Title: "Sign out?", Text: "The VPN goes off and this PC's connection is deleted.", Yes: "Sign Out", No: "Cancel", Careful: true}
			}
		case "box":
			in.Box = nil
			if a.Question == "certificate" {
				if in.Login.Busy = a.On; a.On {
					go d.look(d.link, d.pin)
				}
			}
			if a.Question == "disconnect_all" && a.On {
				*in = window.Input{PCName: in.PCName, Payload: true, Seen: true}
			}
		case "answer":
			if a.Button == "kill" {
				ask := *in.Ask
				ask.Switches = []window.AskSwitch{ask.Switches[0]}
				ask.Switches[0].On = !ask.Switches[0].On
				in.Ask = &ask
			} else {
				in.Ask = nil
			}
		case "login_server":
			if _, web, _ := invitation.ReadLink(a.Server); web || invitation.Is(a.Server) { // pasted
				d.invited(in, a.Server)
				return
			}
			in.Login.Problem = ""
			if _, err := address.Parse(a.Server); err != nil {
				in.Login.Problem = err.Error()
				return
			}
			in.Login.Server, in.Login.Busy = a.Server, true
			d.soon(func(in *window.Input) { in.Login.Busy, in.Login.Who = false, true })
		case "login_back":
			if in.Login.Who {
				in.Login.Who, in.Login.Busy = false, false
			} else {
				in.Login = window.Login{}
			}
		case "login":
			in.Login.Busy, in.Login.Name = true, a.Person
			d.soon(func(in *window.Input) { *in = sample() })
		}
	})
}
