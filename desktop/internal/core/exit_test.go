package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSetExit(t *testing.T) {
	calls, status, answer := 0, 200, `{"ok":true,"result":{"new_config":true,"address":"203.0.113.7"}}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/ops/app.set_exit" || string(body) != `{"exit":"home"}` {
			t.Errorf("got %s %s %s", r.Method, r.URL.Path, body)
		}
		if status == 307 {
			w.Header().Set("Location", "/api/v1/ops/app.set_exit")
		}
		w.WriteHeader(status)
		fmt.Fprint(w, answer)
	}))
	defer srv.Close()
	c, err := New(Settings{Address: srv.URL, PinSHA256: certFingerprint(srv.Certificate())}, "token")
	if err != nil {
		t.Fatal(err)
	}
	if nc, at, err := c.SetExit(context.Background(), "home"); err != nil || !nc || at != "203.0.113.7" {
		t.Fatal(nc, at, err)
	}
	for _, bad := range []struct {
		status int
		answer string
	}{{200, `{"ok":false,"error":{"message":"No."}}`}, {401, ""}, {503, "busy"}, {307, ""}} {
		status, answer, calls = bad.status, bad.answer, 0
		if _, _, err := c.SetExit(context.Background(), "home"); err == nil || calls != 1 {
			t.Errorf("%d: err=%v calls=%d", bad.status, err, calls)
		}
	}
}

// A PC without a token asks for itself, at the server's address inside the VPN, and never sends a token.
func TestDeviceClient(t *testing.T) {
	devicePoll = 20 * time.Millisecond
	status := http.StatusOK
	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-OpsDesk-Device") != "1" || r.Header.Get("X-OpsDesk-Straight") != "1" || r.Header.Get("Authorization") != "" {
			t.Errorf("headers: %v", r.Header)
		}
		w.WriteHeader(status)
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/device":
			fmt.Fprint(w, `{"ok":true,"result":{"me":{"device":"pc","scope":"exit","choices":["uk"],"can_set_exit":true}}}`)
		case "POST /api/v1/device/exit":
			fmt.Fprint(w, `{"ok":true,"result":{"exit":"uk","new_config":false,"address":"203.0.113.7"}}`)
		default:
			t.Errorf("asked for %s %s", r.Method, r.URL.Path)
		}
	})
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	// example.com is in the test certificate; the connection itself must go to the address in the VPN.
	c, err := NewDevice(Settings{Address: "https://example.com:" + port, PinSHA256: pin}, func(context.Context) string { return host })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, at, err := c.SetExit(ctx, "uk"); err != nil || at != "203.0.113.7" {
		t.Fatal(at, err)
	}
	out := make(chan Update, 1)
	go c.Run(ctx, out)
	if u := <-out; u.Link != Connecting {
		t.Fatalf("first: %+v", u)
	}
	if u := <-out; u.Link != Live || !u.Status.Me.CanSetExit || u.Status.Me.Device != "pc" {
		t.Fatalf("then: %+v", u)
	}
	// A server from before this, or one that does not know the PC, is never "token refused".
	for _, bad := range []int{401, 403, 404, 500} {
		status = bad
		if _, err := c.Check(ctx); err == nil || errors.Is(err, ErrRefused) {
			t.Errorf("%d: %v", bad, err)
		}
	}
}

// While the VPN is made anew for another exit node, the app waits for it. It looks for the server nowhere else, and says nothing
// of it; only a server that stays away is told, in words that people know.
func TestTheVPNIsAwayForAMoment(t *testing.T) {
	was := devicePoll
	devicePoll = 200 * time.Millisecond
	defer func() { devicePoll = was }()
	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ok":true,"result":{"me":{"device":"pc"}}}`)
	})
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	var away atomic.Bool
	c, err := NewDevice(Settings{Address: "https://example.com:" + port, PinSHA256: pin}, func(ctx context.Context) string {
		for away.Load() && ctx.Err() == nil {
			time.Sleep(5 * time.Millisecond)
		}
		return host
	})
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport.(*http.Transport).DisableKeepAlives = true
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out := make(chan Update, 100)
	go c.Run(ctx, out)
	next := func() Update {
		select {
		case u := <-out:
			return u
		case <-ctx.Done():
			t.Fatal("nothing is said any more")
			return Update{}
		}
	}
	for next().Link != Live {
	}
	away.Store(true)
	time.AfterFunc(devicePoll*3/2, func() { away.Store(false) })
	for range 4 {
		if u := next(); u.Link != Live {
			t.Fatalf("a moment without the VPN, and it says: %+v", u)
		}
	}
	away.Store(true)
	u := next()
	for u.Link == Live {
		u = next()
	}
	if u.Link != Offline || u.Why != NoAnswer || u.Detail == "" || u.Status == nil || strings.Contains(u.Detail, "lookup") {
		t.Fatalf("%+v", u)
	}
	away.Store(false)
	for next().Link != Live {
	}
}
