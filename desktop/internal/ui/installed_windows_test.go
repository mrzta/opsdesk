package ui

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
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
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"wintray/brand"
	"wintray/internal/core"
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

// winUIClass is the class of every WinUI 3 window.
const winUIClass = "WinUIDesktopWin32WindowClass"

// anna is who signs in to it.
const annasPassword = "ABCD-EFGH-JKMN-PQRS"

// aPage is the little that the app needs of a server's page: signing in, at an address of this machine, and what it says inside
// the VPN. asked has the devices that were asked for, each with the number of its PC.
func aPage(t *testing.T, file wire.Request, inside *netstack.Net, at string) (asked func() []string, end func()) {
	var mu sync.Mutex
	var devices []string
	s, certificate, outside := file.Settings, "", ownAddress(t)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 5\n",
		file.PrivateKey, s.Addresses[0], s.DNS[0], s.Server.PublicKey, s.Server.Endpoint)
	sum := func(key []byte, text string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(text))
		return h.Sum(nil)
	}
	salt, message := []byte("0123456789abcdef"), ""
	salted, err := pbkdf2.Key(sha256.New, strings.ReplaceAll(annasPassword, "-", ""), salt, 100_000, 32)
	if err != nil {
		t.Fatal(err)
	}
	stored := sha256.Sum256(sum(salted, "Client Key"))
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		say := func(result any) { _ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": result}) }
		no := func(status int, text string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": map[string]string{"code": "no", "message": text}})
		}
		in := map[string]string{}
		_ = json.NewDecoder(r.Body).Decode(&in)
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/login":
			_, _ = io.WriteString(w, `{"ok":true,"csrf":"x","no_admin":false}`)
		case "/api/v1/people/hello":
			text := base64.StdEncoding.EncodeToString(salt)
			message = strings.Join([]string{"opsdesk-login-1", in["name"], in["nonce"], "1", text, "100000", "n", certificate}, "\n")
			say(map[string]any{"id": "1", "salt": text, "rounds": 100_000, "nonce": "n"})
		case "/api/v1/people/login":
			proof, _ := base64.StdEncoding.DecodeString(in["proof"])
			client := make([]byte, 32)
			if len(proof) == 32 {
				subtle.XORBytes(client, proof, sum(stored[:], message))
			}
			if sha256.Sum256(client) != stored || in["name"] != "anna" {
				no(http.StatusForbidden, "Wrong name or password.")
				return
			}
			devices = append(devices, in["device"]+" "+in["machine"])
			say(map[string]string{"config": conf, "proof": base64.StdEncoding.EncodeToString(sum(sum(salted, "Server Key"), message))})
		case "/api/v1/device":
			say(map[string]any{"version": "4.8.0", "server_name": "test", "me": thisPC.me()})
		case "/api/v1/device/lan":
			say(thisPC.offer(in["net"], in["public_key"]))
		case "/api/v1/device/exit":
			own := strings.TrimSuffix(s.DNS[0], ".1") + ".0/24"
			say(map[string]any{"exit": in["exit"], "direct": thisPC.connect(outside, own, in["exit"], in["public_key"])})
		default:
			no(http.StatusNotFound, "Not here.")
		}
	})
	// A new server makes a certificate of its own, for its addresses only.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	own := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP(at), net.ParseIP(s.DNS[0])}}
	cert, err := x509.CreateCertificate(rand.Reader, &own, &own, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate = fmt.Sprintf("%x", sha256.Sum256(cert))
	out := httptest.NewUnstartedServer(page)
	out.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}}
	out.Listener.Close()
	if out.Listener, err = net.Listen("tcp4", net.JoinHostPort(at, "8090")); err != nil {
		t.Fatal(err)
	}
	out.StartTLS()
	in, err := inside.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(s.DNS[0]), 8090))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = http.Serve(tls.NewListener(in, out.TLS), page) }()
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(devices)
	}, out.Close
}

var ownAddressOnce string

// ownAddress is this machine's own one, also while a VPN is on.
func ownAddress(t *testing.T) string {
	if ownAddressOnce != "" {
		return ownAddressOnce
	}
	c, err := net.Dial("udp4", "192.0.2.1:9") // nothing is sent: Windows only says which address it would use
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ownAddressOnce = c.LocalAddr().(*net.UDPAddr).IP.String()
	return ownAddressOnce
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
// OPSDESK_BEFORE is the one that people have now: first the new one is installed over it.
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
	hosts := filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "etc", "hosts")
	untouched, err := os.ReadFile(hosts)
	if err != nil {
		t.Fatal(err)
	}
	free := func(when string) {
		t.Helper()
		soon(when+": the hosts file is as it was, to the byte", 10*time.Second, func() bool { now, err := os.ReadFile(hosts); return err == nil && bytes.Equal(now, untouched) })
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
	service := filepath.Join(os.Getenv("ProgramFiles"), brand.This.ServiceFolder, "OpsDeskVPN.exe")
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
			winUIClass+"'))); function by($name,$kind){ $w.FindFirst('Descendants',(New-Object Windows.Automation.AndCondition("+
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
		if !strings.Contains(on, title) || !strings.Contains(on, "Check for updates") {
			t.Fatalf("%s: not %q with the app's update; it shows:\n%s", name, title, on)
		}
		say("%s: %q, with the app's version and its update", name, title)
	}
	write := func(where, text string) {
		t.Helper()
		if out, err := screen("(by '" + where + "' 'Edit').GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('" + text + "')"); err != nil {
			t.Fatalf("nothing can be typed as %s: %v %s", where, err, out)
		}
	}
	signIn := func(server, password string) {
		t.Helper()
		until("Connect this PC", 30*time.Second)
		write("Invitation link or server", server)
		press("Next")
		until("Password", 30*time.Second)
		write("Name", "Anna")
		write("Password", password)
		press("Connect")
	}
	// Whatever goes wrong, the machine gets its internet back: without it nobody ever hears what went wrong.
	t.Cleanup(func() {
		_ = run("taskkill", "/F", "/IM", brand.This.Tray+".exe")
		if letGo(ask) != nil {
			_ = run("net", "stop", brand.This.Service)
			_ = run(service, "--lift")
		}
	})

	if out := past(); len(out) != 2 {
		t.Fatalf("this machine has no internet to begin with: %v", out)
	}
	there := func() bool { _, err := ask(wire.Request{Op: wire.OpStatus}); return err == nil }
	if before := os.Getenv("OPSDESK_BEFORE"); before != "" { // it is open and connected meanwhile
		if err := run("msiexec", "/i", before, "/qn"); err != nil {
			t.Fatalf("installing the version before: %v", err)
		}
		soon("the version before is installed", 30*time.Second, there)
		now, _, nowDies := aServer(t, "10.75.0")
		if res := bring(ask, now, func() {}, func() { time.Sleep(time.Second) }); res.err != nil {
			t.Fatalf("connecting with the version before: %v", res.err)
		}
		old := exec.Command(program)
		if err := old.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second)
		if err := run("msiexec", "/i", msi, "/qn"); err != nil {
			t.Fatalf("installing over the version before: %v", err)
		}
		_ = old.Wait()
		soon("the new version answers", 30*time.Second, there)
		soon("it is connected again by itself", 30*time.Second, func() bool { return status().Server == now.Settings.Server.Endpoint && serverThere(status()) })
		nothing("after the update")
		app := start()
		front("0-updated", "Connecting...")
		leave(app)
		free("updated, then Quit")
		nowDies()
		if _, err := ask(wire.Request{Op: wire.OpForget}); err != nil {
			t.Fatal(err)
		}
		if err := run("msiexec", "/x", msi, "/qn"); err != nil {
			t.Fatalf("uninstalling the update: %v", err)
		}
	}
	if err := run("msiexec", "/i", msi, "/qn"); err != nil {
		t.Fatalf("installing: %v", err)
	}
	soon("installed, and the service answers", 30*time.Second, func() bool { _, err := ask(wire.Request{Op: wire.OpStatus}); return err == nil })
	nas := aDevice(t) // for the end
	app := start()
	front("1-front-page", "Connect this PC")
	leave(app)
	free("nothing set up, then Quit")

	// The way people take: the server, then their name and password, and it is on.
	thisPC.ending = "vpn.example.com"
	thisPC.names = []core.Name{{Name: "lenovo.vpn.example.com", Address: "10.76.0.9", Device: "Lenovo"}, {Name: "www.example.com", Address: "10.76.0.66"}, {Name: "bank.vpn.example.com", Address: "203.0.113.9"}}
	typed, inside, typedDies := aServer(t, "10.76.0")
	asked, pageEnds := aPage(t, typed, inside, ownAddress(t))
	name, err := os.Hostname() // the certificate does not have it, as with a new server
	if err != nil {
		t.Fatal(err)
	}
	app = start()
	signIn(name, "AAAA-AAAA-AAAA-AAAA")
	until("Wrong name or password.", 30*time.Second)
	picture("2-wrong-password")
	free("a wrong password")
	write("Password", strings.ToLower(annasPassword))
	press("Connect")
	until("Protected", 60*time.Second)
	devices := asked()
	if !status().Connected || len(devices) != 1 || !strings.HasPrefix(devices[0], name+" ") || len(devices[0]) != len(name)+33 {
		picture("missing")
		t.Fatalf("signed in: %+v, devices asked for %q", status(), devices)
	}
	picture("3-protected")
	nothing("signed in")
	called := func(name string) string { // to every program of this PC
		all, _ := net.LookupHost(name)
		return strings.Join(all, " ")
	}
	until("Names for your devices", 30*time.Second)
	picture("3-names-ask")
	if at := called("lenovo.vpn.example.com"); at == "10.76.0.9" {
		t.Fatal("names in a public domain, and nobody was asked")
	}
	press("Use them")
	soon("the other device has a name", 30*time.Second, func() bool { return called("lenovo.vpn.example.com") == "10.76.0.9" })
	if text, err := os.ReadFile(hosts); err != nil || strings.Contains(string(text), "www.example.com") || strings.Contains(string(text), "bank.vpn") || called("www.example.com") == "10.76.0.66" {
		t.Fatalf("the server sends people to another website: %v\n%s", err, text)
	}
	leave(app)
	free("signed in, then Quit")
	typedDies()
	pageEnds()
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
	until("No answer from your server", 45*time.Second) // also of one that did answer until now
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

	// Without its service this PC stays closed: only the person opens it.
	closed := func(when string) {
		t.Helper()
		if out := past(); len(out) != 0 {
			t.Fatalf("%s: past the VPN: %v", when, out)
		}
		say("%s: closed", when)
	}
	back := func(when string) {
		t.Helper()
		soon(when+": connected by itself", 40*time.Second, func() bool {
			out, err := ask(wire.Request{Op: wire.OpStatus})
			return err == nil && out.Status != nil && serverThere(out.Status)
		})
		nothing(when)
	}
	if err := run("taskkill", "/F", "/IM", filepath.Base(service)); err != nil {
		t.Fatalf("the service cannot be killed: %v", err)
	}
	closed("the service crashed")
	back("after the crash")
	stop := func() {
		t.Helper()
		if err := run("net", "stop", brand.This.Service); err != nil {
			t.Fatalf("the service cannot be stopped: %v", err)
		}
	}
	begin := func() {
		t.Helper()
		if err := run("net", "start", brand.This.Service); err != nil {
			t.Fatalf("the service does not start: %v", err)
		}
	}
	stop()
	closed("the service is stopped")
	// They are the kind that Windows keeps over a restart, which this machine cannot do.
	kept := filepath.Join(t.TempDir(), "state.xml")
	if out, err := exec.Command("netsh", "wfp", "show", "state", "file="+kept).CombinedOutput(); err != nil {
		t.Fatalf("Windows does not show its rules: %v %s", err, out)
	}
	if text, err := os.ReadFile(kept); err != nil || !slices.ContainsFunc(strings.Split(string(text), "<filterKey>"), func(e string) bool {
		return strings.Contains(e, "Block everything else") && strings.Contains(e, "FWPM_FILTER_FLAG_PERSISTENT")
	}) {
		t.Fatalf("the rules without the service would not outlast a restart: %v", err)
	}
	if err := run(service, "--lift"); err != nil {
		t.Fatalf("the way out does not work: %v", err)
	}
	soon("opened by hand: websites and names work", 15*time.Second, func() bool { return len(past()) == 2 })
	begin()
	back("started again")
	stop()
	begin()
	back("stopped and started")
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

	// Installed again, while the server that was kept is gone: that must not take the internet away. The server was installed
	// again too: the same address, but it does not know this PC.
	if err := run("msiexec", "/i", msi, "/qn"); err != nil {
		t.Fatalf("installing again: %v", err)
	}
	soon("installed again", 30*time.Second, func() bool { _, err := ask(wire.Request{Op: wire.OpStatus}); return err == nil })
	time.Sleep(3 * time.Second)
	if st := status(); st.Want {
		t.Fatalf("connects by itself after a new installation: %+v", st)
	}
	free("installed again")
	if _, err := ask(wire.Request{Op: wire.OpUp}); err != nil {
		t.Fatal(err)
	}
	// Another server, at another address: that the old one goes is a question.
	other, inside, otherDies := aServer(t, "10.80.0")
	asked, pageEnds = aPage(t, other, inside, "127.0.0.1")
	app = start()
	until("No answer from your server", 40*time.Second)
	picture("6-no-answer")
	press("Disconnect and use another server")
	free("another server")
	signIn("127.0.0.1", annasPassword)
	until("Replace the VPN on this PC?", 60*time.Second)
	picture("7-replace")
	press("Replace")
	until("Protected", 60*time.Second)
	if status().Server != other.Settings.Server.Endpoint || !slices.Equal(asked(), devices) {
		t.Fatalf("another server: %+v, devices asked for %q, before %q", status(), asked(), devices)
	}
	picture("8-another-server")
	nothing("connected to the other server")

	// That server is installed again: the same address, with new keys and a new certificate. Signing in is all it takes.
	otherDies()
	pageEnds()
	again, inside, _ := aServer(t, "10.81.0")
	asked, pageEnds = aPage(t, again, inside, ownAddress(t))
	defer func() { pageEnds() }()
	until("No answer from your server", 60*time.Second)
	press("Disconnect and use another server")
	free("a server that was installed again")
	signIn(name, annasPassword)
	until("Protected", 60*time.Second)
	if status().Server != again.Settings.Server.Endpoint || !slices.Equal(asked(), devices) {
		t.Fatalf("a server that was installed again: %+v, devices asked for %q", status(), asked())
	}
	picture("9-installed-again")
	nothing("connected to the server that was installed again")
	leave(app)
	free("Quit, before the next one")

	// Once more, while this PC is disconnected and still has a sign-in from before version 4.5: the app sees the new certificate.
	// It leads to signing in, and what was kept for the server before is gone.
	known, err := core.LoadSettings()
	if err != nil || known.Address == "" {
		t.Fatalf("no server is kept: %+v %v", known, err)
	}
	if err := core.NewVault().Save(known.Address, strings.Repeat("a", 43)); err != nil {
		t.Fatal(err)
	}
	pageEnds()
	last, inside, _ := aServer(t, "10.82.0")
	asked, pageEnds = aPage(t, last, inside, ownAddress(t))
	app = start()
	until("Sign in again", 30*time.Second)
	picture("10-sign-in-again")
	press("Sign in")
	until("Password", 10*time.Second)
	write("Name", "anna")
	write("Password", annasPassword)
	press("Connect")
	until("Protected", 60*time.Second)
	if status().Server != last.Settings.Server.Endpoint || !slices.Equal(asked(), devices) {
		t.Fatalf("signed in again: %+v, devices asked for %q", status(), asked())
	}
	time.Sleep(5 * time.Second) // it has asked the new server
	if on := texts(); strings.Contains(on, "Sign in again") || !strings.Contains(on, "Protected") {
		picture("missing")
		t.Fatalf("after signing in again:\n%s", on)
	}
	if token, err := core.NewVault().Load(known.Address); err != nil || token != "" {
		t.Fatalf("the sign-in for the server before is still there: %v", err)
	}
	picture("11-signed-in-again")
	nothing("signed in again")

	// The network that this PC is on, for the other devices: a container is the device there, and the phone is another one in the VPN.
	network, here, away := joinNetwork(t, nas)
	const port = ":7000"
	self := (&net.Dialer{}).DialContext
	if err := says(self, "tcp4", nas+port); err != nil {
		t.Fatalf("the test's own network does not work: %v", err)
	}
	own, err := net.Listen("tcp4", port) // on this PC itself nobody may come in
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	until("This network: "+network+", not shared", 30*time.Second)
	press("This network: " + network + ", not shared")
	until("Share this network", 10*time.Second)
	turn := func() {
		t.Helper()
		if out, err := screen("(by 'Share this network' 'Button').GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Toggle()"); err != nil {
			t.Fatalf("the switch cannot be turned: %v %s", err, out)
		}
	}
	turn()
	until(network+", waiting for the admin", 30*time.Second)
	picture("12-share-asked")
	phone, linkEnds := thisPC.allow(t, inside, last.Settings.DNS[0])
	defer linkEnds()
	until(network+", shared", 60*time.Second)
	picture("13-shared")
	shared := func(when string) {
		t.Helper()
		for _, kind := range []string{"tcp4", "udp4"} {
			var err error
			for range 6 {
				if err = says(phone.DialContext, kind, nas+port); err == nil {
					break
				}
				time.Sleep(2 * time.Second)
			}
			if err != nil {
				picture("missing")
				t.Fatalf("%s: the phone does not reach the shared network over %s: %v; %+v", when, kind, err, status().Share)
			}
		}
		for _, to := range []string{here + port, ownAddress(t) + port, last.Settings.DNS[0] + ":8090", "1.1.1.1:443"} {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			if c, err := phone.DialContext(ctx, "tcp4", to); err == nil {
				_ = c.Close()
				t.Fatalf("%s: the phone reaches %s through this PC", when, to)
			}
			cancel()
		}
		nothing(when)
	}
	shared("the network is shared")
	if _, err := ask(wire.Request{Op: wire.OpBlock, On: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := net.DialTimeout("tcp4", nas+port, 5*time.Second); !errors.Is(err, syscall.WSAEACCES) {
		t.Fatalf("the home network is closed for this PC, and a program gets there: %v", err)
	}
	// The container has this same Windows with this same firewall, so now it hears nobody either. But what comes to it is noted there: the
	// phone still gets as far as that.
	arrives := func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if c, err := phone.DialContext(ctx, "tcp4", nas+port); err == nil {
			_ = c.Close()
			return true
		}
		file := filepath.Join(t.TempDir(), "netevents.xml")
		if out, err := exec.Command("netsh", "wfp", "show", "netevents", "file="+file).CombinedOutput(); err != nil {
			t.Fatalf("Windows does not say what it dropped: %v %s", err, out)
		}
		text, err := os.ReadFile(file)
		return err == nil && slices.ContainsFunc(strings.Split(string(text), "<header>"), func(e string) bool {
			return strings.Contains(e, "<localAddrV4>"+nas+"<") && strings.Contains(e, "<localPort>"+port[1:]+"<") && strings.Contains(e, "<remoteAddrV4>"+here+"<")
		})
	}
	soon("shared, with the home network closed for this PC: the phone gets there", 40*time.Second, arrives)
	nothing("shared, with the home network closed for this PC")
	if _, err := ask(wire.Request{Op: wire.OpBlock}); err != nil {
		t.Fatal(err)
	}

	// The internet of this PC goes to an exit node, chosen on the web page: both at once.
	thisPC.mu.Lock()
	thisPC.exit = "Testland"
	thisPC.mu.Unlock()
	soon("the exit node is there", 90*time.Second, func() bool { st := status(); return st.Exit == "Testland" && st.Connected })
	shared("shared, with an exit node")
	press("Back")
	until("Going out through: Testland", 30*time.Second)
	until("This network: "+network+", shared", 30*time.Second)
	picture("14-shared-with-exit")
	if at := called("lenovo.vpn.example.com"); at == "10.76.0.9" {
		t.Fatal("the yes to the server before counts for this one")
	}
	press("Use them") // this is another server
	soon("with an exit node the names work too", 30*time.Second, func() bool { return called("lenovo.vpn.example.com") == "10.76.0.9" })
	press("Your devices: lenovo.vpn.example.com")
	until("Copy lenovo.vpn.example.com", 10*time.Second)
	picture("14-your-devices")
	press("Back")
	more := []string{last.Settings.DNS[0][:len(last.Settings.DNS[0])-2] + ".0/24", "192.168.40.0/23"}
	thisPC.mu.Lock()
	thisPC.networks = more
	thisPC.mu.Unlock()
	soon("it hears of another network behind the server", 60*time.Second, func() bool { return slices.Equal(status().Networks, more) })
	shared("shared, with an exit node and another network")

	// Somewhere else nothing is shared, and switched off is off.
	away()
	until(", not shared here", 60*time.Second)
	if says(phone.DialContext, "tcp4", nas+port) == nil {
		t.Fatal("this PC is somewhere else, and the phone still comes in")
	}
	picture("15-away")
	for line := range strings.Lines(texts()) {
		if strings.HasPrefix(line, "This network: ") {
			press(strings.TrimSpace(line))
			break
		}
	}
	until("Share this network", 10*time.Second)
	turn()
	until(", not shared", 20*time.Second)
	soon("the server knows that nothing is shared", 30*time.Second, func() bool { return status().Share == nil && thisPC.state() == "off" })
	nothing("no longer shared")

	// What the app says or asks is a part of its window.
	press("Settings")
	press("About")
	until("Show the licences", 10*time.Second)
	picture("16-about")
	press("OK")
	press("Sign out...")
	until("Sign out on this PC?", 10*time.Second)
	picture("17-question")
	press("Cancel")
	time.Sleep(2 * time.Second)
	if st := status(); !st.There() || !st.Want {
		t.Fatalf("Cancel, and signed out: %+v", st)
	}
	leave(app)
	free("Quit at the end")
	if log, err := os.ReadFile(filepath.Join(os.Getenv("LOCALAPPDATA"), "OpsDesk", "app.log")); err != nil || strings.Contains(string(log), "lookup ") {
		t.Fatalf("the app looked for the server outside the VPN: %v\n%s", err, log)
	}
}
