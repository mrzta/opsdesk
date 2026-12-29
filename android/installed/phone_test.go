// Package installed tries the Android app as a person has it: installed on a phone, with real OpsDesk servers. It needs a
// phone or an emulator that adb reaches, Docker, and a machine that is there for it: OPSDESK_APK is the app to try.
package installed

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mrzta/opsdesk/internal/auth"
)

const (
	app  = "uk.devops.opsdesk"
	here = "10.0.2.2" // this machine, seen from the emulator
)

type trial struct {
	*testing.T
	began time.Time
	heard string // what the last try to reach a website or a name gave
	asked int
}

func (t *trial) say(text string, a ...any) {
	t.Logf("%5.1f s  %s", time.Since(t.began).Seconds(), fmt.Sprintf(text, a...))
}

func (t *trial) run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

func (t *trial) must(name string, args ...string) string {
	t.Helper()
	out, err := t.run(name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

// server is one OpsDesk of its own, with its own ports, keys and account.
type server struct {
	t                   *trial
	name, web, password string // the password is anna's
	host                string
	op                  func(id string, in map[string]any) map[string]any
}

func (t *trial) server(name, host, web, vpn string) *server {
	t.Helper()
	dir, err := os.MkdirTemp("", name) // Docker puts root's files in it, so it is not cleaned up as a test's own
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, c := range [][2]string{{"container_name: opsdesk", "container_name: " + name}, {"name: opsdesk\n", "name: " + name + "\n"},
		{"opsdesk-state", name + "-state"}, {"opsdesk-logs", name + "-logs"}, {"- /etc/opsdesk-vpn:", "- " + dir + "/etc:"}, {"- /etc/wireguard:", "- " + dir + "/wg:"}} {
		if !strings.Contains(text, c[0]) {
			t.Fatalf("compose.yaml has no %q any more", c[0])
		}
		text = strings.ReplaceAll(text, c[0], c[1])
	}
	env := fmt.Sprintf("HOST_IP=%s\nWEB_IP=0.0.0.0\nVPN_PORT=%s\nOPSDESK_VPN_PORT=%s\nOPSDESK_IMAGE=%s\n", host, vpn, web, os.Getenv("OPSDESK_IMAGE"))
	for file, body := range map[string]string{"compose.yaml": text, ".env": env} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &server{t: t, name: name, web: web, host: host}
	compose := []string{"compose", "--project-directory", dir, "-f", filepath.Join(dir, "compose.yaml"), "--env-file", filepath.Join(dir, ".env")}
	t.must("docker", append(compose, "up", "-d")...)
	t.Cleanup(func() { _, _ = t.run("docker", append(compose, "down", "-v")...) })
	s.healthy()
	t.must("docker", "exec", name, "opsdesk", "make-vpn", host)
	t.must("docker", "restart", name)
	s.healthy()
	s.account()
	s.password, _ = s.op("people.add", map[string]any{"name": "anna"})["password"].(string)
	t.say("%s runs, with an account and a person", name)
	return s
}

func (s *server) healthy() {
	s.t.Helper()
	for range 60 {
		if out, _ := s.t.run("docker", "inspect", "-f", "{{.State.Health.Status}}", s.name); strings.TrimSpace(out) == "healthy" {
			return
		}
		time.Sleep(time.Second)
	}
	out, _ := s.t.run("docker", "logs", "--tail", "20", s.name)
	s.t.Fatalf("%s does not become healthy:\n%s", s.name, regexp.MustCompile(`token=\w+`).ReplaceAllString(out, "token=(hidden)"))
}

// account makes the first account with the installer's link, as a person does in the browser.
func (s *server) account() {
	s.t.Helper()
	jar, _ := cookiejar.New(nil)
	web := &http.Client{Jar: jar, Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	at, token := "https://127.0.0.1:"+s.web, strings.TrimSpace(s.t.must("docker", "exec", s.name, "cat", "/var/lib/opsdesk-vpn/setup-token"))
	ask := func(r *http.Request) map[string]any {
		r.Host = s.host + ":" + s.web
		r.Header.Set("Accept", "application/json")
		resp, err := web.Do(r)
		if err != nil {
			s.t.Fatal(errors.New(strings.ReplaceAll(err.Error(), token, "(token)")))
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var out map[string]any
		if json.Unmarshal(body, &out) != nil || resp.StatusCode != http.StatusOK {
			s.t.Fatalf("%s answers %s: %.300s", s.name, resp.Status, body)
		}
		if inner, ok := out["result"].(map[string]any); ok {
			return inner
		}
		return out
	}
	r, _ := http.NewRequest(http.MethodGet, at+"/setup?token="+token, nil)
	csrf, _ := ask(r)["csrf"].(string)
	secret := make([]byte, 12)
	_, _ = rand.Read(secret)
	own := "p" + hex.EncodeToString(secret)
	form := url.Values{"csrf": {csrf}, "token": {token}, "username": {"admin"}, "password": {own}, "confirm": {own}}
	r, _ = http.NewRequest(http.MethodPost, at+"/setup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://"+s.host+":"+s.web)
	ask(r)
	s.op = func(id string, in map[string]any) map[string]any {
		s.t.Helper()
		r, _ := http.NewRequest(http.MethodGet, at+"/api/v1/session", nil)
		csrf, _ := ask(r)["csrf"].(string)
		body, _ := json.Marshal(in)
		r, _ = http.NewRequest(http.MethodPost, at+"/api/v1/ops/"+id, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://"+s.host+":"+s.web)
		r.Header.Set("X-CSRF-Token", csrf)
		return ask(r)
	}
	key, _ := s.op("security.start_2fa", map[string]any{"password": own})["key"].(string) // before anything else
	code, err := auth.TOTPCode(strings.ReplaceAll(key, " ", ""), time.Now().Unix()/auth.TOTPStep)
	if err != nil {
		s.t.Fatal(err)
	}
	s.op("security.confirm_2fa", map[string]any{"code": code})
}

// devices are the server's devices that have really connected.
func (s *server) devices() (names, connected []string) {
	s.t.Helper()
	var state struct {
		Clients []struct{ Name, IP string }
		Peers   []struct {
			Allowed   string
			Handshake float64
		}
	}
	out := s.t.must("docker", "exec", s.name, "opsdesk", "helper", "snapshot")
	if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &state); err != nil {
		s.t.Fatalf("%s: %v", s.name, err)
	}
	for _, c := range state.Clients {
		names = append(names, c.Name)
		for _, p := range state.Peers {
			if strings.HasPrefix(p.Allowed, c.IP+"/") && p.Handshake > 0 {
				connected = append(connected, c.Name)
			}
		}
	}
	return names, connected
}

// node is one thing on the phone's screen, as Android tells it to a screen reader.
type node struct {
	Text   string `xml:"text,attr"`
	Says   string `xml:"content-desc,attr"`
	Class  string `xml:"class,attr"`
	Bounds string `xml:"bounds,attr"`
	Nodes  []node `xml:"node"`
}

func (n node) walk(f func(node)) {
	f(n)
	for _, c := range n.Nodes {
		c.walk(f)
	}
}

func (t *trial) screen() (all []node) {
	for range 4 {
		out, err := t.run("adb", "exec-out", "uiautomator", "dump", "/dev/tty")
		if i, j := strings.Index(out, "<?xml"), strings.LastIndex(out, "</hierarchy>"); err == nil && i >= 0 && j > i {
			var root struct {
				Nodes []node `xml:"node"`
			}
			if xml.Unmarshal([]byte(out[i:j+len("</hierarchy>")]), &root) == nil {
				for _, n := range root.Nodes {
					n.walk(func(n node) { all = append(all, n) })
				}
				return all
			}
		}
		time.Sleep(time.Second)
	}
	return nil
}

func texts(all []node) string {
	var b strings.Builder
	for _, n := range all {
		if s := strings.TrimSpace(n.Text + " " + n.Says); s != "" {
			b.WriteString(s + "\n")
		}
	}
	return b.String()
}

func (t *trial) picture(name string) {
	out, err := exec.Command("adb", "exec-out", "screencap", "-p").Output()
	if err == nil {
		_ = os.WriteFile(filepath.Join(os.Getenv("OPSDESK_PICTURES"), name+".png"), out, 0o600)
	}
}

// until waits for one of these texts on the screen and gives the place of it.
func (t *trial) until(most time.Duration, want ...string) (string, node) {
	t.Helper()
	var on []node
	for start := time.Now(); time.Since(start) < most; time.Sleep(700 * time.Millisecond) {
		on = t.screen()
		for _, w := range want {
			for _, n := range on {
				if n.Text == w || n.Says == w || len(w) > 14 && strings.Contains(n.Text+n.Says, w) {
					t.say("on the screen: %s", w)
					return w, n
				}
			}
		}
	}
	t.picture("missing")
	t.Fatalf("not on the screen within %s: %q but\n%s", most, want, texts(on))
	return "", node{}
}

func (t *trial) tap(n node) {
	t.Helper()
	var x0, y0, x1, y1 int
	if _, err := fmt.Sscanf(n.Bounds, "[%d,%d][%d,%d]", &x0, &y0, &x1, &y1); err != nil {
		t.Fatalf("no place on the screen: %+v", n)
	}
	t.must("adb", "shell", "input", "tap", fmt.Sprint((x0+x1)/2), fmt.Sprint((y0+y1)/2))
	time.Sleep(600 * time.Millisecond)
}

func (t *trial) press(text string) {
	t.Helper()
	_, n := t.until(30*time.Second, text)
	t.tap(n)
}

// fill types into the field with this number, counted from the top.
func (t *trial) fill(field int, text string) {
	t.Helper()
	var fields []node
	for start := time.Now(); time.Since(start) < 40*time.Second && len(fields) <= field; time.Sleep(700 * time.Millisecond) {
		fields = nil
		for _, n := range t.screen() {
			if strings.HasSuffix(n.Class, "EditText") {
				fields = append(fields, n)
			}
		}
	}
	if len(fields) <= field {
		t.picture("missing")
		t.Fatalf("no field %d on the screen:\n%s", field, texts(t.screen()))
	}
	t.tap(fields[field])
	t.must("adb", "shell", "input", "keyevent", "KEYCODE_MOVE_END")
	t.must("adb", append([]string{"shell", "input", "keyevent"}, strings.Fields(strings.Repeat("KEYCODE_DEL ", len(fields[field].Text)+1))...)...)
	t.must("adb", "shell", "input", "text", text)
}

// online says whether a website answers the phone.
func (t *trial) online() bool {
	t.heard, _ = t.run("adb", "shell", `(printf 'HEAD / HTTP/1.0\r\n\r\n'; sleep 2) | nc -w 4 1.1.1.1 80 2>&1 | head -1`)
	return strings.Contains(t.heard, "HTTP/")
}

// names says whether the phone can look up a name that nobody asked for before: only the DNS server it uses now can know it.
func (t *trial) names() bool {
	t.asked++
	out, _ := t.run("adb", "shell", fmt.Sprintf("ping -c 1 -W 2 trial%d.%s.nip.io 2>&1 | head -1", t.asked, "1.1.1.1"))
	t.heard = strings.TrimSpace(out)
	return strings.Contains(out, "(1.1.1.1)")
}

func (t *trial) soon(what string, most time.Duration, ok func() bool) {
	t.Helper()
	for start := time.Now(); !ok(); time.Sleep(time.Second) {
		if time.Since(start) > most {
			t.picture("missing")
			t.Fatalf("%s: not within %s; the phone said %q; on the screen is\n%s", what, most, t.heard, texts(t.screen()))
		}
	}
	t.say("%s", what)
}

// connectTo is what a person does: the server, then the name and the password.
func (t *trial) connectTo(s *server, at, password string) {
	t.Helper()
	t.until(30*time.Second, "Connect this phone")
	t.fill(0, at)
	t.must("adb", "shell", "input", "keyevent", "KEYCODE_ENTER")
	t.until(60*time.Second, "Password")
	t.fill(0, "Anna")
	t.fill(1, password)
	t.must("adb", "shell", "input", "keyevent", "KEYCODE_ENTER")
}

func TestInstalled(tt *testing.T) {
	apk := os.Getenv("OPSDESK_APK")
	if apk == "" {
		tt.Skip("only on a machine that is there for it")
	}
	t := &trial{T: tt, began: time.Now()}
	old := t.server("trial-old", here, "8090", "51820")
	bridge := strings.Fields(t.must("ip", "-4", "-o", "addr", "show", "docker0"))[3] // another address, so another server
	other, _, _ := strings.Cut(bridge, "/")
	fresh := t.server("trial-new", other, "8091", "51821")
	t.must("adb", "install", "-g", apk)
	t.must("adb", "logcat", "-c")
	defer func() {
		out, _ := t.run("adb", "logcat", "-d", "-s", "AndroidRuntime:E")
		if strings.Contains(out, "FATAL EXCEPTION") {
			t.Errorf("the app crashed:\n%.3000s", out)
		}
	}()
	for start := time.Now(); !t.online(); time.Sleep(time.Second) {
		if time.Since(start) > time.Minute {
			ways, _ := t.run("adb", "shell", "ip route; ping -c 1 -W 2 10.0.2.2; ping -c 1 -W 2 1.1.1.1; which nc")
			t.Fatalf("the phone has no internet to begin with: %q\n%s", t.heard, ways)
		}
	}
	t.say("the phone has internet to begin with")

	// The server, a wrong password, the right one, and it is on.
	t.must("adb", "shell", "am", "start", "-W", "-n", app+"/.MainActivity")
	t.until(60*time.Second, "Check for updates")
	t.picture("1-first-page")
	t.connectTo(old, here+".nip.io", "AAAA-AAAA-AAAA-AAAA")
	t.until(30*time.Second, "Wrong name or password")
	t.picture("2-wrong-password")
	t.fill(1, strings.ToLower(old.password))
	t.must("adb", "shell", "input", "keyevent", "KEYCODE_ENTER")
	t.press("Continue") // "Turn on the VPN?"
	t.press("OK")       // Android's own question
	t.until(60*time.Second, "Connected")
	t.picture("3-connected")
	t.must("adb", "shell", "cmd", "uimode", "night", "yes") // the app draws itself again
	time.Sleep(3 * time.Second)
	t.until(20*time.Second, "Connected")
	t.picture("3-dark")
	t.press("Protection and settings")
	t.until(20*time.Second, "Kill switch")
	t.picture("3-protection")
	t.must("adb", "shell", "input", "keyevent", "KEYCODE_BACK")
	t.must("adb", "shell", "cmd", "uimode", "night", "no")
	time.Sleep(3 * time.Second)
	t.until(20*time.Second, "Connected")
	if names, on := old.devices(); len(on) != 1 {
		t.Fatalf("the server's devices: %v, connected %v", names, on)
	}
	t.soon("websites answer through the VPN", 30*time.Second, t.online)
	t.soon("and names are looked up through it", 30*time.Second, t.names)

	// The server dies: nothing gets out, until the person says so.
	t.must("docker", "stop", old.name)
	time.Sleep(3 * time.Second)
	if t.online() {
		t.Fatal("the server is dead, and something still gets out")
	}
	t.say("the server is dead: nothing gets out")
	for range 4 { // somebody goes on trying
		t.online()
	}
	t.until(45*time.Second, "No answer from your server")
	t.picture("4-no-answer")

	// To a new server that does not answer yet: the old connection stays. Then to the same one, once it does.
	firewall := func(what string) { // the hosting company's
		for _, at := range []string{"filter INPUT", "raw OUTPUT"} {
			table, chain, _ := strings.Cut(at, " ")
			t.must("sudo", "iptables", "-t", table, what, chain, "-p", "udp", "--dport", "51821", "-j", "DROP")
		}
	}
	firewall("-I")
	another := func(button string) {
		t.press(button)
		t.soon("disconnected, and websites answer as before", 30*time.Second, t.online)
		t.connectTo(fresh, other+":8091", fresh.password)
		t.press("Replace")
	}
	another("Disconnect and use another server")
	t.until(90*time.Second, "VPN from before is back")
	t.picture("5-kept")
	t.soon("and the internet is as it was", 30*time.Second, t.online)
	firewall("-D")
	another("Use another server")
	t.until(60*time.Second, "Connected")
	t.picture("6-new-server")
	names, on := fresh.devices()
	if len(on) != 1 {
		t.Fatalf("the new server's devices: %v, connected %v", names, on)
	}
	t.soon("websites answer through the new server", 30*time.Second, t.online)
	t.soon("and names are looked up through it", 30*time.Second, t.names)
	if out := t.must("adb", "shell", "dumpsys", "connectivity"); !bytes.Contains([]byte(out), []byte("VPN")) {
		t.Error("Android knows of no VPN")
	}

	// Whoever runs the server switches the person off, and on again.
	fresh.op("people.switch", map[string]any{"name": "anna", "on": false})
	t.soon("switched off on the server: nothing gets out", 30*time.Second, func() bool { return !t.online() })
	fresh.op("people.switch", map[string]any{"name": "anna", "on": true})
	t.soon("and on again", 90*time.Second, t.online)

	// Signed out, and in again: the server gives this phone the device back that it had.
	t.press("Settings of this phone")
	t.picture("7-settings")
	t.press("Sign out…")
	t.press("Sign out")
	t.soon("signed out: websites answer as before", 30*time.Second, t.online)
	t.connectTo(fresh, other+":8091", fresh.password)
	t.until(60*time.Second, "Connected")
	if again, on := fresh.devices(); !slices.Equal(again, names) || len(on) != 1 {
		t.Fatalf("signed in again: %v, before %v, connected %v", again, names, on)
	}
	t.soon("websites answer after signing in again", 30*time.Second, t.online)
	t.aSharedNetwork(fresh)
	t.press("Disconnect")
	t.soon("disconnected at the end", 30*time.Second, t.online)
}
