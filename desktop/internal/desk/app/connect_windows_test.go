//go:build windows

package app

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wintray/internal/desk/bridge"
	"wintray/internal/desk/link"
	"wintray/internal/desk/store"
)

// The first screen against a server with its own certificate, without a window to draw in.
func TestConnect(t *testing.T) {
	server := func() (*httptest.Server, string) {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, "<title>OpsDesk</title>")
		}))
		t.Cleanup(s.Close)
		sum := sha256.Sum256(s.Certificate().Raw)
		return s, hex.EncodeToString(sum[:])
	}
	s, pin := server()
	token := strings.Repeat("ab", 24)

	type got struct{ code, origin string }
	var codes []got
	path := filepath.Join(t.TempDir(), "settings.json")
	posted := make(chan func(), 8)
	fresh := func(saved store.Settings) *Desk {
		codes = nil
		d := &Desk{settings: saved, settingsPath: path, done: make(chan struct{}), ctrl: &Controller{closed: true}}
		d.opts = Options{Logf: t.Logf, RunLater: func(f func()) { posted <- f },
			OnCode: func(code, origin string) { codes = append(codes, got{code, origin}) }}
		return d
	}
	connect := func(d *Desk, raw string) {
		t.Helper()
		d.Connect(raw)
		select {
		case f := <-posted:
			f()
		case <-time.After(30 * time.Second):
			t.Fatal("no answer")
		}
	}

	// A typed address: the certificate is shown as the installer shows it, and nothing is opened or kept until the yes.
	d := fresh(store.Settings{})
	connect(d, strings.TrimPrefix(s.URL, "https://"))
	shown := strings.ToUpper(pin[:2] + ":" + pin[2:4] + ":" + pin[4:6])
	if saved, _ := store.Load(path); saved.Address != "" || d.settings.Address != "" || d.offer != (offer{s.URL, pin}) || !strings.Contains(d.line, shown) {
		t.Fatalf("a typed address was taken without a question: %+v, %q", d.offer, d.line)
	}
	d.onCancel()
	if d.onTrust(); d.settings.Address != "" {
		t.Fatal("a yes after Cancel")
	}
	connect(d, strings.TrimPrefix(s.URL, "https://"))
	d.onTrust()
	if saved, err := store.Load(path); err != nil || saved.Address != s.URL || saved.PinSHA256 != pin || d.offer != (offer{}) {
		t.Fatalf("a typed address: %+v, %v", saved, err)
	}

	// The link in the server's log names no certificate: that asks too, and its token goes nowhere before the yes.
	d = fresh(store.Settings{})
	d.link = link.Link{Origin: s.URL, Token: token}
	connect(d, s.URL)
	if d.settings.Address != "" || d.offer != (offer{s.URL, pin}) {
		t.Fatalf("a link without a certificate: %+v, %+v", d.settings, d.offer)
	}
	if d.onCancel(); d.link != (link.Link{}) {
		t.Fatal("the link's token is kept after the no")
	}

	// Later another certificate: nothing is opened until the person says yes.
	old := store.Settings{Address: s.URL, PinSHA256: strings.Repeat("0", 64), SignedIn: true}
	d = fresh(old)
	connect(d, s.URL)
	if d.settings != old || d.offer != (offer{s.URL, pin}) {
		t.Fatalf("a changed certificate: %+v, %+v", d.settings, d.offer)
	}
	if d.onTrust(); d.settings.PinSHA256 != pin || !d.settings.SignedIn {
		t.Fatalf("after the yes: %+v", d.settings)
	}

	// The link of a new server that did not answer at its own address, and the address typed instead: the
	// token waits for the account page there.
	data, err := os.ReadFile("../../vpn/wire/testdata/code.txt")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.TrimSpace(string(data))
	d = fresh(store.Settings{})
	d.link = link.Link{Origin: "https://203.0.113.9:8090", Token: token, Cert: pin, Code: code}
	connect(d, s.URL)
	if d.settings.Address != s.URL || d.settings.PinSHA256 != pin || d.link.Origin != s.URL || d.link.Token != token || len(codes) != 0 {
		t.Fatalf("a link: %+v, %+v", d.settings, d.link)
	}
	// After the account the VPN is offered, once, for the address in use.
	d.handleBridge(bridge.Message{Action: "session", On: false})
	if len(codes) != 0 {
		t.Fatal("the VPN was offered before the account")
	}
	d.handleBridge(bridge.Message{Action: "session", On: true})
	d.handleBridge(bridge.Message{Action: "session", On: true})
	if len(codes) != 1 || codes[0] != (got{code, s.URL}) || d.link != (link.Link{}) || !d.settings.SignedIn {
		t.Fatalf("after the account: %+v, %+v", codes, d.link)
	}

	// A link for another certificate: this server never gets the token.
	d = fresh(store.Settings{})
	d.link = link.Link{Origin: s.URL, Token: token, Cert: strings.Repeat("1", 64), Code: code}
	connect(d, s.URL)
	if d.link != (link.Link{}) || d.offer.pin != pin || d.settings.Address != "" {
		t.Fatalf("a link of another server: %+v, %+v", d.link, d.offer)
	}

	// The page is blocked, but the link has the VPN: that is the way in then.
	d = fresh(store.Settings{})
	d.link = link.Link{Origin: "https://127.0.0.1:1", Token: token, Cert: pin, Code: code}
	connect(d, "https://127.0.0.1:1")
	if len(codes) != 1 || codes[0] != (got{code, ""}) || d.link.Token != token || !strings.Contains(d.line, "answer the other window first") {
		t.Fatalf("a blocked page: %+v, %q", codes, d.line)
	}

	// An address typed for the first time that does not answer: not a word about a VPN that was never there.
	d = fresh(store.Settings{})
	connect(d, "https://127.0.0.1:1")
	if !strings.Contains(d.line, "TCP port 8090") || strings.Contains(d.line, "VPN") {
		t.Fatalf("a server that does not answer the first time: %q", d.line)
	}

	// The VPN is on and no address is saved: the server at its other end is opened without a question, once.
	host := strings.TrimPrefix(s.URL, "https://")
	d = fresh(store.Settings{})
	d.Find(host)
	d.Find(host)
	select {
	case f := <-posted:
		f()
	case <-time.After(30 * time.Second):
		t.Fatal("the server in the VPN was not found")
	}
	if d.settings.Address != s.URL || d.settings.PinSHA256 != pin || len(posted) != 0 {
		t.Fatalf("the server in the VPN: %+v", d.settings)
	}
	// A saved address always wins.
	d = fresh(old)
	if d.Find(host); !d.findAt.IsZero() || d.settings != old {
		t.Fatalf("a saved address was replaced: %+v", d.settings)
	}

	// A link that only works on the server itself is said at once.
	d.Connect("https://127.0.0.1:8090/setup?token=" + token)
	if d.link != (link.Link{}) || len(posted) != 0 {
		t.Fatalf("a link for the server itself: %+v", d.link)
	}
}
