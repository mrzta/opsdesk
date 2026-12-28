package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "odk_test-secret-token-1234567890"

func startTLS(t *testing.T, h http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, certFingerprint(srv.Certificate())
}

func assertNoToken(t *testing.T, text string) {
	t.Helper()
	if strings.Contains(text, testToken) {
		t.Fatalf("token leaked into: %s", text)
	}
}

func requireBearer(t *testing.T, w http.ResponseWriter, r *http.Request) bool {
	t.Helper()
	if strings.Contains(r.URL.String(), testToken) {
		t.Errorf("token appeared in URL: %s", r.URL.String())
	}
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid or expired token"}`))
		return false
	}
	return true
}

func statusBody(t *testing.T, st Status) []byte {
	t.Helper()
	b, err := json.Marshal(struct {
		OK     bool   `json:"ok"`
		Result Status `json:"result"`
	}{true, st})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeSSEStatus(t *testing.T, w http.ResponseWriter, st Status) {
	t.Helper()
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(w, "event: status\ndata: %s\n\n", b)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func writeSSEPing(w http.ResponseWriter) {
	_, _ = io.WriteString(w, "event: ping\ndata: {}\n\n")
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func sampleStatus() Status {
	return Status{
		Version:    "3.2.1",
		ServerName: "homeserver",
		Health:     Health{State: "ok", Label: "WireGuard up", Detail: "wg0: up"},
		Alerts: []Alert{{
			ID: "a1", Severity: "warning", Tone: "warn", Title: "Disk high",
			Subject: "server", Since: 1700000000, URL: "/app/hosts/1/health",
		}},
		Devices: []Device{{
			ID: "d1", Name: "alice", Online: true, State: "online",
			Tone: "ok", Label: "Online", Managed: false,
		}},
		Exits: Exits{
			Nodes:   []ExitNode{{Name: "uk", Exit: true, Lost: 0}},
			Devices: map[string]string{"alice": "uk"},
		},
		Missing: []string{},
	}
}

func TestCheckPinRight(t *testing.T) {
	want := sampleStatus()
	var gotAuth, gotPath, gotMethod atomic.Value
	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(t, w, r) {
			return
		}
		gotAuth.Store(r.Header.Get("Authorization"))
		gotPath.Store(r.URL.RequestURI())
		gotMethod.Store(r.Method)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(statusBody(t, want))
	})
	c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("status = %+v, want %+v", *got, want)
	}
	if gotAuth.Load() != "Bearer "+testToken {
		t.Fatalf("auth header = %v", gotAuth.Load())
	}
	if gotPath.Load() != "/api/v1/ops/app.status" {
		t.Fatalf("request URI = %v", gotPath.Load())
	}
	if gotMethod.Load() != http.MethodGet {
		t.Fatalf("method = %v", gotMethod.Load())
	}
	if LevelOf(Update{Link: Live, Status: got}) != Warning {
		// sample has a warning alert
		t.Fatal("expected warning level for sample alert")
	}
}

func TestCheckCertificateChecks(t *testing.T) {
	var hits atomic.Int32
	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(statusBody(t, sampleStatus()))
	})

	t.Run("wrong pin", func(t *testing.T) {
		wrong := "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00"
		if wrong == pin {
			wrong = "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA"
		}
		c, err := New(Settings{Address: srv.URL, PinSHA256: wrong}, testToken)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Check(context.Background())
		var ce *CertError
		if !errors.As(err, &ce) {
			t.Fatalf("wrong pin error = %T %v, want *CertError", err, err)
		}
		if ce.SHA256 != pin {
			t.Fatalf("CertError SHA = %q, want %q", ce.SHA256, pin)
		}
		assertNoToken(t, err.Error())
		if !strings.Contains(err.Error(), pin) {
			t.Fatalf("error text does not show fingerprint: %v", err)
		}
	})

	t.Run("no pin rejects self-signed", func(t *testing.T) {
		c, err := New(Settings{Address: srv.URL}, testToken)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Check(context.Background())
		var ce *CertError
		if !errors.As(err, &ce) {
			t.Fatalf("untrusted cert error = %T %v, want *CertError", err, err)
		}
		if ce.SHA256 != pin {
			t.Fatalf("CertError SHA = %q, want %q", ce.SHA256, pin)
		}
		assertNoToken(t, err.Error())
	})

	if hits.Load() != 0 {
		t.Fatalf("rejected certificates still reached the handler %d times", hits.Load())
	}

	// A pinned certificate that is valid and matches is accepted (right pin).
	if p, err := normalizePin(strings.ReplaceAll(strings.ToLower(pin), ":", "")); err != nil || p != pin {
		t.Fatalf("normalizePin = %q, %v; want %q", p, err, pin)
	}
	if _, err := New(Settings{Address: "http://server.example", PinSHA256: pin}, testToken); err == nil ||
		!strings.Contains(err.Error(), "https") {
		t.Fatalf("http address error = %v", err)
	} else {
		assertNoToken(t, err.Error())
	}
	if _, err := New(Settings{Address: srv.URL, PinSHA256: "not a pin"}, testToken); err == nil {
		t.Fatal("bad pin accepted")
	}
	if _, err := New(Settings{Address: srv.URL}, ""); err == nil {
		t.Fatal("empty token accepted")
	}
	if _, err := New(Settings{Address: srv.URL}, "abc\nX-Evil: 1"); err == nil {
		t.Fatal("newline token accepted")
	}
}

func TestCheckRedirect(t *testing.T) {
	want := sampleStatus()
	t.Run("another host", func(t *testing.T) {
		var otherHits atomic.Int32
		other, _ := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
			otherHits.Add(1)
			_, _ = w.Write(statusBody(t, want))
		})
		target := other.URL + "/api/v1/ops/app.status"
		srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target, http.StatusFound)
		})
		c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Check(context.Background())
		if err == nil {
			t.Fatal("cross-host redirect followed")
		}
		assertNoToken(t, err.Error())
		if !strings.Contains(err.Error(), other.Listener.Addr().String()) {
			t.Fatalf("error does not name the address to use: %v", err)
		}
		if otherHits.Load() != 0 {
			t.Fatal("redirect target was contacted")
		}
	})

	t.Run("redirect to http", func(t *testing.T) {
		srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://other.example/api/v1/ops/app.status", http.StatusFound)
		})
		c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Check(context.Background())
		if err == nil {
			t.Fatal("http redirect followed")
		}
		assertNoToken(t, err.Error())
		if !strings.Contains(err.Error(), "https://other.example") {
			t.Fatalf("error does not name the secure address to use: %v", err)
		}
	})

	t.Run("relative redirect on same server", func(t *testing.T) {
		var movedHits atomic.Int32
		srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/ops/app.status" {
				http.Redirect(w, r, "/moved", http.StatusFound)
				return
			}
			if r.URL.Path == "/moved" {
				if !requireBearer(t, w, r) {
					return
				}
				movedHits.Add(1)
				_, _ = w.Write(statusBody(t, want))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		})
		c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.Check(context.Background())
		if err != nil || got.Version != want.Version || movedHits.Load() != 1 {
			t.Fatalf("same-host redirect: status=%+v err=%v hits=%d", got, err, movedHits.Load())
		}
	})
}

func TestCheckErrorsAndLimits(t *testing.T) {
	t.Run("401 refused", func(t *testing.T) {
		srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid or expired token"}`))
		})
		c, _ := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
		_, err := c.Check(context.Background())
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("err = %v, want ErrRefused", err)
		}
		assertNoToken(t, err.Error())
	})

	t.Run("server error and redaction", func(t *testing.T) {
		mode := atomic.Int32{}
		srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
			switch mode.Load() {
			case 0:
				w.WriteHeader(http.StatusInternalServerError)
			case 1:
				_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"bad","message":"invalid ` + testToken + `"}}`))
			case 2:
				_, _ = w.Write([]byte(`not json ` + testToken))
			case 3:
				_, _ = w.Write([]byte(strings.Repeat("x", maxStatusBytes+1)))
			}
		})
		c, _ := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
		for _, m := range []int32{0, 1, 2, 3} {
			mode.Store(m)
			_, err := c.Check(context.Background())
			if err == nil {
				t.Fatalf("mode %d: expected error", m)
			}
			assertNoToken(t, err.Error())
		}
		mode.Store(3)
		_, err := c.Check(context.Background())
		if !strings.Contains(err.Error(), "too large") {
			t.Fatalf("oversized status error = %v", err)
		}
	})

	for _, code := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(fmt.Sprintf("Retry-After on %d", code), func(t *testing.T) {
			srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(code)
			})
			c, _ := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
			_, err := c.Check(context.Background())
			var be *busyError
			if !errors.As(err, &be) || be.wait != 7*time.Second {
				t.Fatalf("err = %T %v, want busyError 7s", err, err)
			}
			assertNoToken(t, err.Error())
		})
	}
}

func startRun(t *testing.T, c *Client, buffer int) (context.CancelFunc, chan Update, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan Update, buffer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx, out)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Run did not stop after cancel")
		}
	})
	return cancel, out, done
}

func nextUpdate(t *testing.T, out <-chan Update, after time.Duration) Update {
	t.Helper()
	select {
	case u := <-out:
		return u
	case <-time.After(after):
		t.Fatalf("timed out waiting for update")
		return Update{}
	}
}

func TestRunLiveAndCancels(t *testing.T) {
	want := sampleStatus()
	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/stream" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !requireBearer(t, w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "retry: 5000\n\n")
		writeSSEStatus(t, w, want)
		writeSSEPing(w)
		<-r.Context().Done()
	})
	c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
	if err != nil {
		t.Fatal(err)
	}
	_, out, done := startRun(t, c, 8)
	first := nextUpdate(t, out, 3*time.Second)
	if first.Link != Connecting {
		t.Fatalf("first update link = %v, want Connecting", first.Link)
	}
	live := nextUpdate(t, out, 3*time.Second)
	if live.Link != Live || live.Status == nil || !reflect.DeepEqual(*live.Status, want) {
		t.Fatalf("live update = %+v", live)
	}
	if live.At.IsZero() {
		t.Fatal("live update has no time")
	}
	if LevelOf(live) != Warning {
		t.Fatalf("LevelOf live = %v, want Warning", LevelOf(live))
	}
	// Pings must not cause extra state updates.
	select {
	case u := <-out:
		t.Fatalf("unexpected update after ping: %+v", u)
	case <-time.After(80 * time.Millisecond):
	}
	// Cancel through a separate context check: Run must exit promptly.
	c2, cancel2 := context.WithCancel(context.Background())
	out2 := make(chan Update, 4)
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		c.Run(c2, out2)
	}()
	<-out2 // Connecting
	<-out2 // Live
	cancel2()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop on context cancel")
	}
	_ = done
}

func TestRunRefusedStopsForGood(t *testing.T) {
	t.Run("initial 401", func(t *testing.T) {
		var streams atomic.Int32
		srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
			streams.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		})
		c, _ := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
		_, out, done := startRun(t, c, 4)
		first := nextUpdate(t, out, 2*time.Second)
		if first.Link != Connecting {
			t.Fatalf("first = %+v", first)
		}
		second := nextUpdate(t, out, 2*time.Second)
		if second.Link != Refused {
			t.Fatalf("second link = %v, want Refused", second.Link)
		}
		assertNoToken(t, second.Why)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Run did not stop on Refused")
		}
		if streams.Load() != 1 {
			t.Fatalf("stream attempts = %d, want 1", streams.Load())
		}
	})

	t.Run("revoked after being live", func(t *testing.T) {
		var streams atomic.Int32
		srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
			n := streams.Add(1)
			if n > 1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if !requireBearer(t, w, r) {
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			writeSSEStatus(t, w, sampleStatus())
			// The server ends the stream on purpose; the next connect finds the token revoked.
		})
		c, _ := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
		_, out, done := startRun(t, c, 8)
		if u := nextUpdate(t, out, 2*time.Second); u.Link != Connecting {
			t.Fatalf("first = %+v", u)
		}
		live := nextUpdate(t, out, 2*time.Second)
		if live.Link != Live || live.Status == nil {
			t.Fatalf("live = %+v", live)
		}
		refused := nextUpdate(t, out, 2*time.Second)
		if refused.Link != Refused || refused.Status == nil || refused.Status.ServerName != "homeserver" {
			t.Fatalf("refused update should keep last status: %+v", refused)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Run did not stop on Refused")
		}
		if streams.Load() != 2 {
			t.Fatalf("stream attempts = %d, want 2", streams.Load())
		}
	})
}

func TestRunBadCertKeepsRetrying(t *testing.T) {
	oldMin, oldMax := minBackoff, maxBackoff
	minBackoff, maxBackoff = 20*time.Millisecond, 80*time.Millisecond
	t.Cleanup(func() { minBackoff, maxBackoff = oldMin, oldMax })

	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	wrong := strings.TrimSuffix(strings.Repeat("00:", 32), ":")
	c, err := New(Settings{Address: srv.URL, PinSHA256: wrong}, testToken)
	if err != nil {
		t.Fatal(err)
	}
	_, out, done := startRun(t, c, 32)
	if first := nextUpdate(t, out, 2*time.Second); first.Link != Connecting {
		t.Fatalf("first = %+v", first)
	}
	badCerts := 0
	deadline := time.After(2 * time.Second)
	for badCerts < 2 {
		select {
		case u := <-out:
			if u.Link == BadCert {
				if u.CertSHA256 != pin {
					t.Fatalf("BadCert SHA = %q, want %q", u.CertSHA256, pin)
				}
				badCerts++
			}
		case <-done:
			t.Fatal("Run stopped on BadCert")
		case <-deadline:
			t.Fatalf("saw %d BadCert updates, want at least 2 retries", badCerts)
		}
	}
	select {
	case <-done:
		t.Fatal("Run stopped on BadCert")
	default:
	}
}

func TestRunShortStreamWaitsBeforeReconnect(t *testing.T) {
	var streams atomic.Int32
	starts := make(chan time.Time, 4)
	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(t, w, r) {
			return
		}
		starts <- time.Now()
		if streams.Add(1) == 1 {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			writeSSEStatus(t, w, sampleStatus())
			return // ends right after the first status
		}
		<-r.Context().Done()
	})
	c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
	if err != nil {
		t.Fatal(err)
	}
	_, out, _ := startRun(t, c, 8)
	<-out // Connecting
	<-out // Live
	var first, second time.Time
	select {
	case first = <-starts:
	case <-time.After(2 * time.Second):
		t.Fatal("first stream did not start")
	}
	// The first timestamp may be the one already buffered; force ordering by
	// consuming from the channel only once per request.
	select {
	case second = <-starts:
	case <-time.After(3 * time.Second):
		t.Fatal("stream did not reconnect after a short first stream")
	}
	if gap := second.Sub(first); gap < 900*time.Millisecond {
		t.Fatalf("reconnected after %v, want at least 1s", gap)
	}
}

func TestRunObeysRetryAfter(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	var streams atomic.Int32
	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		switch streams.Add(1) {
		case 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			if !requireBearer(t, w, r) {
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			writeSSEStatus(t, w, sampleStatus())
			<-r.Context().Done()
		}
	})
	c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
	if err != nil {
		t.Fatal(err)
	}
	_, out, _ := startRun(t, c, 16)
	if u := nextUpdate(t, out, 2*time.Second); u.Link != Connecting {
		t.Fatalf("first = %+v", u)
	}
	var busyWhys []string
	deadline := time.After(6 * time.Second)
	for {
		select {
		case u := <-out:
			if u.Link == Offline {
				busyWhys = append(busyWhys, u.Why)
				assertNoToken(t, u.Why)
			}
			if u.Link == Live {
				mu.Lock()
				ts := append([]time.Time(nil), times...)
				mu.Unlock()
				if len(ts) != 3 {
					t.Fatalf("stream attempts = %d, want 3", len(ts))
				}
				if ts[1].Sub(ts[0]) < 900*time.Millisecond {
					t.Fatalf("first Retry-After wait too short: %v", ts[1].Sub(ts[0]))
				}
				if ts[2].Sub(ts[1]) < 900*time.Millisecond {
					t.Fatalf("second Retry-After wait too short: %v", ts[2].Sub(ts[1]))
				}
				if len(busyWhys) != 2 {
					t.Fatalf("busy offline updates = %d (%v), want 2", len(busyWhys), busyWhys)
				}
				for _, why := range busyWhys {
					if !strings.Contains(why, "busy") || !strings.Contains(why, "1s") {
						t.Fatalf("busy why = %q", why)
					}
				}
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for Live after Retry-After waits")
		}
	}
}

func TestRunDeadStream(t *testing.T) {
	oldDead, oldMin, oldMax := deadAfter, minBackoff, maxBackoff
	deadAfter, minBackoff, maxBackoff = 150*time.Millisecond, 25*time.Millisecond, 80*time.Millisecond
	t.Cleanup(func() { deadAfter, minBackoff, maxBackoff = oldDead, oldMin, oldMax })

	var streams atomic.Int32
	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(t, w, r) {
			return
		}
		streams.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		writeSSEStatus(t, w, sampleStatus())
		// Never send a ping or more data: the client must call this dead.
		<-r.Context().Done()
	})
	c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
	if err != nil {
		t.Fatal(err)
	}
	_, out, _ := startRun(t, c, 16)
	if u := nextUpdate(t, out, 2*time.Second); u.Link != Connecting {
		t.Fatalf("first = %+v", u)
	}
	live := nextUpdate(t, out, 2*time.Second)
	if live.Link != Live || live.Status == nil {
		t.Fatalf("live = %+v", live)
	}
	started := time.Now()
	off := nextUpdate(t, out, 2*time.Second)
	if off.Link != Offline {
		t.Fatalf("expected Offline after silence, got %+v", off)
	}
	if elapsed := time.Since(started); elapsed < 100*time.Millisecond || elapsed > 1200*time.Millisecond {
		t.Fatalf("dead stream noticed after %v (deadAfter=150ms)", elapsed)
	}
	if off.Status == nil || off.Status.ServerName != "homeserver" {
		t.Fatalf("offline update lost last status: %+v", off)
	}
	if !off.At.Equal(live.At) {
		t.Fatalf("offline At = %v, want last true At %v", off.At, live.At)
	}
	if !strings.Contains(off.Why, "nothing") {
		t.Fatalf("offline why = %q", off.Why)
	}
	assertNoToken(t, off.Why)
	reconnected := nextUpdate(t, out, 2*time.Second)
	if reconnected.Link != Live {
		t.Fatalf("reconnect update = %+v, want Live", reconnected)
	}
	if streams.Load() < 2 {
		t.Fatalf("stream attempts = %d, want at least 2", streams.Load())
	}
}

func TestRunPingsKeepStreamAlive(t *testing.T) {
	oldDead, oldMin, oldMax := deadAfter, minBackoff, maxBackoff
	deadAfter, minBackoff, maxBackoff = 120*time.Millisecond, 20*time.Millisecond, 60*time.Millisecond
	t.Cleanup(func() { deadAfter, minBackoff, maxBackoff = oldDead, oldMin, oldMax })

	var streams atomic.Int32
	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(t, w, r) {
			return
		}
		streams.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		writeSSEStatus(t, w, sampleStatus())
		ticker := time.NewTicker(40 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				writeSSEPing(w)
			}
		}
	})
	c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
	if err != nil {
		t.Fatal(err)
	}
	_, out, _ := startRun(t, c, 16)
	<-out // Connecting
	<-out // Live
	deadline := time.After(350 * time.Millisecond)
	for {
		select {
		case u := <-out:
			if u.Link == Offline || u.Link == Refused || u.Link == BadCert {
				t.Fatalf("pings did not keep stream alive: %+v", u)
			}
		case <-deadline:
			if streams.Load() != 1 {
				t.Fatalf("stream attempts = %d, want 1 while pings arrive", streams.Load())
			}
			return
		}
	}
}

func TestRunOversizedInputs(t *testing.T) {
	oldDead, oldMin, oldMax := deadAfter, minBackoff, maxBackoff
	deadAfter, minBackoff, maxBackoff = 2*time.Second, 200*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { deadAfter, minBackoff, maxBackoff = oldDead, oldMin, oldMax })

	cases := []struct {
		name string
		pay  string
		want string
	}{
		{
			name: "endless line",
			pay:  "data: " + strings.Repeat("a", maxStatusBytes+2048),
			want: "too long",
		},
		{
			name: "status over 2 MB",
			pay:  "event: status\ndata: " + strings.Repeat("x", maxStatusBytes+100) + "\n\n",
			want: "too large",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
				if !requireBearer(t, w, r) {
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				writeSSEStatus(t, w, sampleStatus())
				_, _ = io.WriteString(w, tc.pay)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				<-r.Context().Done()
			})
			c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
			if err != nil {
				t.Fatal(err)
			}
			_, out, _ := startRun(t, c, 8)
			if u := nextUpdate(t, out, 2*time.Second); u.Link != Connecting {
				t.Fatalf("first = %+v", u)
			}
			if live := nextUpdate(t, out, 2*time.Second); live.Link != Live {
				t.Fatalf("live = %+v", live)
			}
			off := nextUpdate(t, out, 3*time.Second)
			if off.Link != Offline || !strings.Contains(off.Why, tc.want) {
				t.Fatalf("update = %+v, want Offline containing %q", off, tc.want)
			}
			assertNoToken(t, off.Why)
		})
	}
}

func TestNewsAcrossServerRestart(t *testing.T) {
	oldMin, oldMax := minBackoff, maxBackoff
	minBackoff, maxBackoff = 20*time.Millisecond, 80*time.Millisecond
	t.Cleanup(func() { minBackoff, maxBackoff = oldMin, oldMax })

	alertA := Alert{ID: "a", Severity: "warning", Title: "A", URL: "/app/a"}
	alertB := Alert{ID: "b", Severity: "critical", Title: "B", URL: "/app/b"}
	statusWith := func(alerts ...Alert) Status {
		if alerts == nil {
			alerts = []Alert{}
		}
		return Status{Version: "3.2.1", ServerName: "homeserver", Health: Health{State: "ok"}, Alerts: alerts}
	}
	payloads := []Status{
		statusWith(alertA),
		statusWith(alertA, alertB),
		statusWith(alertB),
		statusWith(),
		statusWith(alertB),
	}

	var srv *httptest.Server
	var streams atomic.Int32
	handler := func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(t, w, r) {
			return
		}
		n := int(streams.Add(1))
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if n <= 0 || n > len(payloads) {
			<-r.Context().Done()
			return
		}
		writeSSEStatus(t, w, payloads[n-1])
		if n == 2 {
			// Cut the connection like a server restart/drop, not a clean end.
			srv.CloseClientConnections()
			return
		}
		if n == len(payloads) {
			<-r.Context().Done()
		}
	}
	srv = httptest.NewUnstartedServer(http.HandlerFunc(handler))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pin := certFingerprint(srv.Certificate())

	c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
	if err != nil {
		t.Fatal(err)
	}
	_, out, _ := startRun(t, c, 64)

	var news News
	var liveSeen int
	var freshIDs []string
	timeout := time.After(6 * time.Second)
	for liveSeen < len(payloads) {
		select {
		case u := <-out:
			if u.Link != Live {
				continue
			}
			liveSeen++
			fresh := news.Fresh(u)
			for _, a := range fresh {
				freshIDs = append(freshIDs, a.ID)
			}
			if liveSeen == 2 && len(news.Fresh(u)) != 0 {
				t.Fatal("Fresh returned an alert twice for the same update")
			}
			if liveSeen == 2 && u.Status != nil && len(u.Status.Alerts) != 2 {
				t.Fatalf("live 2 status alerts = %+v", u.Status.Alerts)
			}
		case <-timeout:
			t.Fatalf("timed out after %d live updates; fresh=%v", liveSeen, freshIDs)
		}
	}
	// A was open at start (no notification); B opened once; B stayed open through
	// restarts without a second notification; then B closed and reopened -> notify again.
	want := []string{"b", "b"}
	if !reflect.DeepEqual(freshIDs, want) {
		t.Fatalf("Fresh alerts over restart = %v, want %v", freshIDs, want)
	}
}

func TestRunZeroRetryAfterUsesBackoff(t *testing.T) {
	var hits atomic.Int32
	srv, pin := startTLS(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	c, err := New(Settings{Address: srv.URL, PinSHA256: pin}, testToken)
	if err != nil {
		t.Fatal(err)
	}
	cancel, out, _ := startRun(t, c, 16)
	_ = nextUpdate(t, out, 2*time.Second) // Connecting
	_ = nextUpdate(t, out, 2*time.Second) // Offline after first 429
	time.Sleep(150 * time.Millisecond)
	cancel()
	if got := hits.Load(); got > 2 {
		t.Fatalf("Retry-After: 0 caused tight reconnect loop (%d hits in 150ms)", got)
	}
}
