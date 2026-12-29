package ui

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"wintray/brand"
	"wintray/internal/vpn/win"
	"wintray/internal/vpn/wire"
)

// aServer is a WireGuard server on this machine, and the file of this PC for it. Behind it is no internet. inside is its network.
func aServer(t *testing.T, net string) (file wire.Request, inside *netstack.Net, die func()) {
	key := func() *ecdh.PrivateKey {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	server, pc, text := key(), key(), base64.StdEncoding.EncodeToString
	behind, inside, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(net + ".1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	d := device.NewDevice(behind, conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, "server: "))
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
		Server: wire.Place{Endpoint: fmt.Sprintf("%s:%d", ownAddress(t), port), PublicKey: text(server.PublicKey().Bytes())}}}, inside, d.Close
}

// aPage is the little that the app needs of a server's page, where somebody is signed in already: at this machine's own address,
// and inside the VPN. code is its check code; added has the devices that were made.
func aPage(t *testing.T, file wire.Request, inside *netstack.Net) (code string, added func() []string) {
	var mu sync.Mutex
	var names []string
	s := file.Settings
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 5\n",
		file.PrivateKey, s.Addresses[0], s.DNS[0], s.Server.PublicKey, s.Server.Endpoint)
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		say := func(result any) { _ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": result}) }
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/login":
			_, _ = io.WriteString(w, `{"ok":true,"csrf":"x","no_admin":false}`)
		case "/api/v1/session":
			say(map[string]any{"user": "admin", "csrf": "x", "app_version": "4.4.2", "api_version": 1, "vpn_ready": true})
		case "/api/v1/ops/clients.list":
			say(map[string]any{"clients": []any{}})
		case "/api/v1/ops/links.list":
			say(map[string]any{"nodes": []any{}, "exits": map[string]string{}})
		case "/api/v1/ops/clients.add":
			var in struct{ Name string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			names = append(names, in.Name)
			mu.Unlock()
			say(map[string]string{"name": in.Name})
		case "/api/v1/ops/clients.get_config":
			say(map[string]string{"name": r.URL.Query().Get("name"), "config": conf})
		case "/api/v1/device":
			say(map[string]any{"version": "4.4.2", "server_name": "test", "me": map[string]any{"device": "pc", "scope": "device", "can_set_exit": true}})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"ok":false,"error":{"code":"not_found","message":"Not here."}}`)
		}
	})
	out := httptest.NewUnstartedServer(page)
	out.Listener.Close()
	var err error
	if out.Listener, err = net.Listen("tcp4", net.JoinHostPort(ownAddress(t), "8090")); err != nil {
		t.Fatal(err)
	}
	out.StartTLS()
	t.Cleanup(out.Close)
	in, err := inside.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(s.DNS[0]), 8090))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = http.Serve(tls.NewListener(in, out.TLS), page) }()
	sum := sha256.Sum256(out.Certificate().Raw)
	return strings.ReplaceAll(fmt.Sprintf("% X", sum), " ", ":"), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(names)
	}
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
	// screen runs a line of PowerShell with the app's window as $w, as Windows gives it to a screen reader, and by() to find a thing in it.
	screen := func(line string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes; "+
			"$a=[Windows.Automation.AutomationElement]; $w=$a::RootElement.FindFirst('Children',(New-Object Windows.Automation.PropertyCondition($a::ClassNameProperty,'"+
			brand.This.Tray+uiClass+"'))); function by($name,$kind){ $w.FindFirst('Descendants',(New-Object Windows.Automation.AndCondition("+
			"(New-Object Windows.Automation.PropertyCondition($a::NameProperty,$name)),(New-Object Windows.Automation.PropertyCondition($a::ControlTypeProperty,"+
			"[Windows.Automation.ControlType]::$kind))))) }; "+line).CombinedOutput()
		return strings.ReplaceAll(string(out), "\u200b", ""), err
	}
	texts := func() string {
		out, err := screen("$w.FindAll('Descendants',[Windows.Automation.Condition]::TrueCondition) | ForEach-Object { if(-not $_.Current.IsOffscreen){ $_.Current.Name } }")
		if err != nil {
			return "(not read: " + err.Error() + ") " + out
		}
		return out
	}
	press := func(button string) {
		t.Helper()
		if out, err := screen("(by '" + button + "' 'Button').GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()"); err != nil {
			t.Fatalf("%q cannot be pressed: %v %s", button, err, out)
		}
	}
	until := func(text string, most time.Duration) string {
		t.Helper()
		on := ""
		for start := time.Now(); time.Since(start) < most; time.Sleep(time.Second) {
			if on = texts(); strings.Contains(on, text) {
				say("on the screen: %s", text)
				return on
			}
		}
		picture("missing")
		t.Fatalf("not on the screen within %s: %q but\n%s", most, text, on)
		return ""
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

	// The way most people take: the server's name, its check code, the sign-in, and it is on.
	typed, inside, typedDies := aServer(t, "10.76.0")
	code, added := aPage(t, typed, inside)
	name, err := os.Hostname() // the certificate does not have it, as with a new server
	if err != nil {
		t.Fatal(err)
	}
	app = start()
	until("Connect this PC", 30*time.Second)
	if out, err := screen("(by 'Link or address of your server' 'Edit').GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('" + name + "')"); err != nil {
		t.Fatalf("nothing can be typed: %v %s", err, out)
	}
	press("Connect")
	if on := until("It is the same", 30*time.Second); !strings.Contains(on, code) {
		t.Fatalf("not the server's check code %s:\n%s", code, on)
	}
	picture("2-check-code")
	press("It is the same")
	until("Protected", 60*time.Second)
	if !vpnPage() || !status().Connected || len(added()) != 1 {
		picture("missing")
		t.Fatalf("typed a name: VPN page %v, %+v, devices made %v", vpnPage(), status(), added())
	}
	picture("3-protected")
	nothing("typed a name")
	leave(app)
	free("typed a name, then Quit")
	typedDies()
	if _, err := ask(wire.Request{Op: wire.OpForget}); err != nil {
		t.Fatal(err)
	}

	old, _, oldDies := aServer(t, "10.77.0")
	if res := bring(ask, old, func() {}, second); res.err != nil {
		t.Fatalf("connecting: %v", res.err)
	}
	time.Sleep(2 * time.Second)
	nothing("connected")
	app = start()
	front("4-connected", "Connecting...")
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
	fresh, _, freshDies := aServer(t, "10.78.0")
	if res := bring(ask, fresh, func() {}, second); !errors.Is(res.err, errReplace) {
		t.Fatalf("the old one goes without a question: %v", res.err)
	}
	silent, _, silentDies := aServer(t, "10.79.0")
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
	front("5-new-server", "Connecting...")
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
