package ui

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"wintray/brand"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
)

// nowhere is the network behind a test server: what arrives is dropped.
type nowhere struct{ events chan tun.Event }

func (n nowhere) File() *os.File                         { return nil }
func (n nowhere) Read([][]byte, []int, int) (int, error) { <-n.events; return 0, os.ErrClosed }
func (n nowhere) Write(b [][]byte, _ int) (int, error)   { return len(b), nil }
func (n nowhere) MTU() (int, error)                      { return 1420, nil }
func (n nowhere) Name() (string, error)                  { return "nowhere", nil }
func (n nowhere) Events() <-chan tun.Event               { return n.events }
func (n nowhere) Close() error                           { close(n.events); return nil }
func (n nowhere) BatchSize() int                         { return 1 }

// aServer is a WireGuard server on this machine, and the file of this PC for it.
func aServer(t *testing.T, net string) (file wire.Request, die func()) {
	key := func() *ecdh.PrivateKey {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	server, pc, text := key(), key(), base64.StdEncoding.EncodeToString
	d := device.NewDevice(nowhere{make(chan tun.Event)}, conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, "server: "))
	if err := d.IpcSet("private_key=" + hex.EncodeToString(server.Bytes()) + "\nlisten_port=0\npublic_key=" +
		hex.EncodeToString(pc.PublicKey().Bytes()) + "\nallowed_ip=" + net + ".2/32\n"); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	state, err := d.IpcGet()
	port := 0
	for _, line := range strings.Split(state, "\n") {
		_, _ = fmt.Sscanf(line, "listen_port=%d", &port)
	}
	if err != nil || port == 0 {
		t.Fatalf("the test server has no port: %v", err)
	}
	return wire.Request{Op: wire.OpImport, PrivateKey: text(pc.Bytes()), Settings: &wire.Settings{Addresses: []string{net + ".2/32"},
		Allowed: []string{"0.0.0.0/0", "::/0"}, DNS: []string{net + ".1"}, Keepalive: 5,
		Server: wire.Place{Endpoint: fmt.Sprintf("%s:%d", ownAddress(t), port), PublicKey: text(server.PublicKey().Bytes())}}}, d.Close
}

func ownAddress(t *testing.T) string {
	c, err := net.Dial("udp4", "192.0.2.1:9") // nothing is sent: Windows only says which address it would use
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

// past says what gets out beside the VPN: a website, and a name asked at a DNS server of the person's own choice.
func past() (out []string) {
	if c, err := net.DialTimeout("tcp4", "1.1.1.1:443", 3*time.Second); err == nil {
		_ = c.Close()
		out = append(out, "a website")
	}
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", "8.8.8.8:53")
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := r.LookupHost(ctx, "example.com"); err == nil {
		out = append(out, "a name")
	}
	return out
}

func adapter() bool {
	_, err := net.InterfaceByName(brand.This.Adapter)
	return err == nil
}

// TestInstalled tries the app as a person has it: installed on a real Windows, with WireGuard's driver, the service and the
// icon next to the clock. GitHub runs it on a machine of its own for every release before that is published. It takes the
// internet of the machine away for up to a minute at a time. OPSDESK_INSTALLED is the installer to try, and may not be a PC in use.
func TestInstalled(t *testing.T) {
	msi := os.Getenv("OPSDESK_INSTALLED")
	if msi == "" {
		t.Skip("only on a machine that is there for it")
	}
	began := time.Now()
	say := func(text string, a ...any) {
		t.Logf("%5.1f s  %s", time.Since(began).Seconds(), fmt.Sprintf(text, a...))
	}
	run := func(name string, args ...string) error { return exec.Command(name, args...).Run() }
	soon := func(what string, most time.Duration, ok func() bool) {
		t.Helper()
		for start := time.Now(); !ok(); time.Sleep(200 * time.Millisecond) {
			if time.Since(start) > most {
				t.Fatalf("%s: not within %s", what, most)
			}
		}
		say("%s", what)
	}
	nothing := func(when string) {
		t.Helper()
		if out := past(); !adapter() || len(out) != 0 {
			t.Fatalf("%s: adapter there: %v, past the VPN: %v", when, adapter(), out)
		}
		say("%s: nothing gets past the VPN", when)
	}
	free := func(when string) {
		t.Helper()
		soon(when+": the adapter is gone", 10*time.Second, func() bool { return !adapter() })
		soon(when+": websites and names work as before", 15*time.Second, func() bool { return len(past()) == 2 })
	}
	status := func() *wire.Status {
		out, err := ask(wire.Request{Op: wire.OpStatus})
		if err != nil {
			t.Fatal(err)
		}
		return out.Status
	}
	picture := func(name string) {
		at := filepath.Join(os.Getenv("OPSDESK_PICTURES"), name+".png")
		if err := run("powershell", "-NoProfile", "-Command", "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; "+
			"$b=[Windows.Forms.SystemInformation]::VirtualScreen; $i=New-Object Drawing.Bitmap $b.Width,$b.Height; "+
			"[Drawing.Graphics]::FromImage($i).CopyFromScreen($b.Location,[Drawing.Point]::Empty,$b.Size); $i.Save('"+at+"')"); err != nil {
			t.Logf("no picture of %s: %v", name, err)
		}
	}
	program := filepath.Join(os.Getenv("ProgramFiles"), brand.This.ServiceFolder, brand.This.Tray+".exe")
	window := func() uintptr {
		at, _, _ := findWindowEx.Call(0, 0, uintptr(unsafe.Pointer(ptr(brand.This.Tray+"Window"))), 0)
		return at
	}
	start := func() *exec.Cmd {
		t.Helper()
		app := exec.Command(program)
		if err := app.Start(); err != nil {
			t.Fatal(err)
		}
		soon("the app is there", 20*time.Second, func() bool { return window() != 0 })
		time.Sleep(3 * time.Second) // it has asked the service
		return app
	}
	leave := func(app *exec.Cmd) { // the word at the icon
		t.Helper()
		postMessage.Call(window(), WM_COMMAND, 9003, 0)
		gone := make(chan error, 1)
		go func() { gone <- app.Wait() }()
		select {
		case <-gone:
			say("the app is gone")
		case <-time.After(15 * time.Second):
			_ = app.Process.Kill()
			t.Fatal("Quit does not end the app")
		}
	}
	second := func() { time.Sleep(time.Second) }
	// texts is what the app's window shows, as Windows tells it to a screen reader.
	texts := func() string {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", "Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes; "+
			"$a=[Windows.Automation.AutomationElement]; $w=$a::RootElement.FindFirst('Children',(New-Object Windows.Automation.PropertyCondition($a::ClassNameProperty,'"+
			brand.This.Tray+uiClass+"'))); $w.FindAll('Descendants',[Windows.Automation.Condition]::TrueCondition) | "+
			"ForEach-Object { if(-not $_.Current.IsOffscreen){ $_.Current.Name } }").CombinedOutput()
		if err != nil {
			return "(not read: " + err.Error() + ") " + string(out)
		}
		return string(out)
	}
	// vpnPage says whether this PC's own VPN page fills the window: else its frame is only the bar on top, or not there.
	vpnPage := func() bool {
		main, _, _ := findWindowEx.Call(0, 0, uintptr(unsafe.Pointer(ptr(brand.This.Tray+uiClass))), 0)
		pane, _, _ := findWindowEx.Call(main, 0, uintptr(unsafe.Pointer(ptr(brand.This.Tray+paneClass))), 0)
		var all, part rect32
		getClientRectProc.Call(main, uintptr(unsafe.Pointer(&all)))
		getClientRectProc.Call(pane, uintptr(unsafe.Pointer(&part)))
		on, _, _ := isWindowVisibleProc.Call(pane)
		return main != 0 && pane != 0 && on != 0 && part.Bottom == all.Bottom
	}
	front := func(name, title string) {
		t.Helper()
		on := ""
		for range 8 {
			if on = texts(); strings.Contains(on, title) && strings.Contains(on, "Check for updates") {
				break
			}
			time.Sleep(2 * time.Second)
		}
		picture(name)
		own := title != "Connect this PC"
		if !strings.Contains(on, title) || !strings.Contains(on, "Check for updates") || vpnPage() != own {
			t.Fatalf("%s: not %q with the app's update; the VPN page fills the window: %v; it shows:\n%s", name, title, vpnPage(), on)
		}
		say("%s: %q, with the app's version and its update", name, title)
	}
	// Whatever goes wrong, the machine gets its internet back: without it nobody ever hears what went wrong.
	t.Cleanup(func() {
		_ = run("taskkill", "/F", "/IM", brand.This.Tray+".exe")
		if letGo(ask) != nil {
			_ = run("net", "stop", brand.This.Service)
		}
	})

	if out := past(); len(out) != 2 {
		t.Fatalf("this machine has no internet to begin with: %v", out)
	}
	if err := run("msiexec", "/i", msi, "/qn"); err != nil {
		t.Fatalf("installing: %v", err)
	}
	soon("installed, and the service answers", 30*time.Second, func() bool { _, err := ask(wire.Request{Op: wire.OpStatus}); return err == nil })
	app := start()
	front("1-front-page", "Connect this PC")
	leave(app)
	free("nothing set up, then Quit")

	old, oldDies := aServer(t, "10.77.0")
	if res := bring(ask, old, func() {}, second); res.err != nil {
		t.Fatalf("connecting: %v", res.err)
	}
	time.Sleep(2 * time.Second)
	nothing("connected")
	app = start()
	front("2-connected", "Connecting...")
	oldDies()
	time.Sleep(3 * time.Second)
	nothing("the server is dead")
	_ = app.Process.Kill()
	_ = app.Wait()
	time.Sleep(3 * time.Second)
	nothing("the app crashed")
	app = start()
	leave(app)
	free("Quit, with a dead server")
	if st := status(); st.Want || !st.There() {
		t.Fatalf("after Quit: %+v", st)
	}

	// Connected to the dead one again, and then to others.
	if _, err := ask(wire.Request{Op: wire.OpUp}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	nothing("connecting to the dead server")
	fresh, freshDies := aServer(t, "10.78.0")
	if res := bring(ask, fresh, func() {}, second); !errors.Is(res.err, errReplace) {
		t.Fatalf("the old one goes without a question: %v", res.err)
	}
	silent, silentDies := aServer(t, "10.79.0")
	silentDies()
	silent.Replace = true
	if res := bring(ask, silent, func() {}, second); res.old != oldKept || status().Server != old.Settings.Server.Endpoint || !status().Want {
		t.Fatalf("a new server that does not answer: %+v, now %+v", res, status())
	}
	nothing("back to the one before")
	fresh.Replace = true
	if res := bring(ask, fresh, func() {}, second); res.err != nil || res.status.Server != fresh.Settings.Server.Endpoint {
		t.Fatalf("from the dead server to a new one: %+v", res)
	}
	time.Sleep(2 * time.Second)
	nothing("connected to the new server")
	app = start()
	front("3-new-server", "Connecting...")
	leave(app)
	free("Quit, while connected")

	// The way out that always has to work.
	if _, err := ask(wire.Request{Op: wire.OpUp}); err != nil {
		t.Fatal(err)
	}
	soon("connected again", 20*time.Second, func() bool { return serverThere(status()) })
	freshDies()
	time.Sleep(2 * time.Second)
	nothing("before uninstalling")
	if err := run("msiexec", "/x", msi, "/qn"); err != nil {
		t.Fatalf("uninstalling: %v", err)
	}
	free("uninstalled")
	if _, err := win.Ask(wire.Request{Op: wire.OpStatus}); err == nil {
		t.Fatal("the service is still there")
	}
}
