package logship

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wintray/internal/core"
)

type recordedCall struct {
	Auth string
	Body core.LogsPayload
	Raw  int
}

type logServer struct {
	srv   *httptest.Server
	pin   string
	mu    sync.Mutex
	calls []recordedCall
	// answer returns status, body and abort-after-recording for this call number (1-based).
	answer func(call int, p core.LogsPayload) (int, string, bool)
}

func newLogServer(t *testing.T, answer func(int, core.LogsPayload) (int, string, bool)) *logServer {
	t.Helper()
	ls := &logServer{answer: answer}
	ls.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/ops/logs.send" {
			http.NotFound(w, r)
			return
		}
		var p core.LogsPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		ls.mu.Lock()
		ls.calls = append(ls.calls, recordedCall{Auth: r.Header.Get("Authorization"), Body: p})
		n := len(ls.calls)
		ls.mu.Unlock()
		status, text, abort := 200, "", false
		if ls.answer != nil {
			status, text, abort = ls.answer(n, p)
		}
		if abort {
			panic(http.ErrAbortHandler)
		}
		if text == "" {
			if status == 200 {
				text = fmt.Sprintf(`{"ok":true,"result":{"accepted":%d,"repeated":0}}`, len(p.Lines))
			} else {
				text = `{"ok":false,"error":{"code":"internal","message":"no"}}`
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(text))
	}))
	ls.srv.StartTLS()
	t.Cleanup(ls.srv.Close)
	sum := sha256.Sum256(ls.srv.Certificate().Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	ls.pin = strings.Join(parts, ":")
	return ls
}

func (ls *logServer) all() []recordedCall {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return append([]recordedCall(nil), ls.calls...)
}

func testAuth(ls *logServer, token, scope string) func() Auth {
	return func() Auth {
		return Auth{
			Settings: core.Settings{Address: ls.srv.URL, PinSHA256: ls.pin},
			Token:    token, Scope: scope, Device: "LAPTOP",
		}
	}
}

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	data := ""
	for _, l := range lines {
		data += l + "\n"
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func appendLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLogShip(t *testing.T) {
	t.Run("cleaning", func(t *testing.T) {
		key := "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
		cases := map[string]string{
			`C:\Users\Alice\Documents\a.txt`:                `C:\Users\~\Documents\a.txt`,
			`C:/Users/Bob Smith/AppData/Local`:              `C:/Users/~/AppData/Local`,
			`\\server\Users\Carol\share\file`:               `\\server\Users\~\share\file`,
			`%USERPROFILE%\secret.txt`:                      `~\secret.txt`,
			"key " + key + " done":                          "key [hidden] done",
			"tok odk_abc-DEF_12345 here":                    "tok [hidden] here",
			"Authorization: Bearer abc.def-123":             "Authorization: [hidden]",
			"password=hunter2 token: abc123 key=xyz":        "password=[hidden] token: [hidden] key=[hidden]",
			"https://srv.example/app?server=db&token=abc12": "https://srv.example/app",
			"open /pc/join?code=ABCD-EFGH":                  "open [link]",
			"see https://srv.example/invite/verysecret123":  "see [link]",
			"a\x00b\nc\td\r":                                "ab c d",
		}
		for in, want := range cases {
			if got := CleanText(in); got != want {
				t.Errorf("CleanText(%q) = %q, want %q", in, got, want)
			}
		}
		long := CleanText(strings.Repeat("é", 2505))
		if len([]rune(long)) != maxTextRunes {
			t.Errorf("long text has %d runes, want %d", len([]rune(long)), maxTextRunes)
		}
		level, part, text := Classify("[error] vpn: tunnel failed", "app")
		if level != Error || part != "vpn" || text != "vpn: tunnel failed" {
			t.Errorf("tagged classify = %q %q %q", level, part, text)
		}
		level, part, _ = Classify("window: could not open the page", "app")
		if level != Error || part != "page" {
			t.Errorf("heuristic error = %q %q", level, part)
		}
		level, part, _ = Classify("vpn: disconnected", "app")
		if level != Warn || part != "vpn" {
			t.Errorf("heuristic warn = %q %q", level, part)
		}
		level, part, _ = Classify("exit: changed to home", "app")
		if level != Info || part != "exit" {
			t.Errorf("exit classify = %q %q", level, part)
		}
	})

	t.Run("resume", func(t *testing.T) {
		ls := newLogServer(t, nil)
		dir := t.TempDir()
		path := filepath.Join(dir, "app.log")
		writeLines(t, path,
			"2026-01-02 03:04:05 [info] app: started",
			"2026-01-02 03:04:06 [warn] vpn: disconnected: lost")
		state := filepath.Join(dir, "logship.json")
		opts := Options{
			Version: "3.2.70", StatePath: state,
			Sources: []FileSource{{Name: "app", Path: path, Prefix: "a", Part: "app"}},
			Auth:    testAuth(ls, "tok", "manage"),
		}
		s := New(opts)
		s.collect(context.Background(), false)
		if !s.sendOnce(context.Background()) {
			t.Fatal("first send failed")
		}
		calls := ls.all()
		if len(calls) != 1 || len(calls[0].Body.Lines) != 2 {
			t.Fatalf("calls = %+v", calls)
		}
		if calls[0].Auth != "Bearer tok" || calls[0].Body.App != "windows" ||
			calls[0].Body.Version != "3.2.70" || calls[0].Body.Device != "LAPTOP" {
			t.Fatalf("payload header = %+v", calls[0])
		}
		if l := calls[0].Body.Lines[0]; l.Text != "app: started" || l.Level != Info || l.Part != "app" ||
			!strings.HasPrefix(l.Ref, "a1-") || !strings.Contains(l.Ref, ":") {
			t.Errorf("first line = %+v", l)
		}
		if l := calls[0].Body.Lines[1]; l.Level != Warn || l.Part != "vpn" || !strings.Contains(l.Text, "disconnected") {
			t.Errorf("second line = %+v", l)
		}
		if _, err := os.Stat(state); err != nil {
			t.Fatalf("state file not saved: %v", err)
		}

		// A new shipper with the saved place sends nothing again.
		s2 := New(opts)
		s2.collect(context.Background(), false)
		if s2.sendOnce(context.Background()) {
			t.Fatal("restart sent old lines again")
		}
		if len(ls.all()) != 1 {
			t.Fatal("restart made a call")
		}

		// A look token waits quietly and keeps its lines for a later token.
		look := opts
		look.Auth = testAuth(ls, "tok", "look")
		appendLine(t, path, "2026-01-02 03:04:07 [error] update: failed")
		s3 := New(look)
		s3.collect(context.Background(), false)
		if s3.sendOnce(context.Background()) || len(ls.all()) != 1 {
			t.Fatal("a look token sent log lines")
		}

		// The same saved place plus the new line sends only that line.
		appendLine(t, path, "2026-01-02 03:04:08 [info] app: still here")
		s4 := New(opts)
		s4.collect(context.Background(), false)
		if !s4.sendOnce(context.Background()) {
			t.Fatal("new line was not sent")
		}
		calls = ls.all()
		if len(calls) != 2 || len(calls[1].Body.Lines) != 2 {
			t.Fatalf("after restart calls = %+v", calls)
		}
		seen := map[string]bool{}
		for _, c := range calls {
			for _, l := range c.Body.Lines {
				if seen[l.Ref] {
					t.Errorf("ref %q sent twice", l.Ref)
				}
				seen[l.Ref] = true
			}
		}
	})

	t.Run("rotation", func(t *testing.T) {
		ls := newLogServer(t, nil)
		dir := t.TempDir()
		path := filepath.Join(dir, "agent.log")
		writeLines(t, path, "2026-01-02 04:00:00 [info] managing started")
		state := filepath.Join(dir, "logship.json")
		opts := Options{
			Version: "3.2.70", StatePath: state,
			Sources: []FileSource{{Name: "agent", Path: path, Prefix: "g", Part: "agent"}},
			Auth:    testAuth(ls, "tok", "exit"),
		}
		s := New(opts)
		s.collect(context.Background(), false)
		if !s.sendOnce(context.Background()) {
			t.Fatal("first send failed")
		}

		// While the app is not looking: another line lands, then the file rotates.
		appendLine(t, path, "2026-01-02 04:00:01 [info] old line remains")
		if err := os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
		writeLines(t, path, "2026-01-02 04:00:02 [info] new generation line")

		s2 := New(opts)
		s2.collect(context.Background(), false)
		if !s2.sendOnce(context.Background()) {
			t.Fatal("rotated lines were not sent")
		}
		calls := ls.all()
		if len(calls) != 2 || len(calls[1].Body.Lines) != 2 {
			t.Fatalf("rotation calls = %+v", calls)
		}
		a, b := calls[1].Body.Lines[0], calls[1].Body.Lines[1]
		if a.Text != "old line remains" || b.Text != "new generation line" {
			t.Fatalf("rotation order = %q then %q", a.Text, b.Text)
		}
		if strings.Split(a.Ref, ":")[0] == strings.Split(b.Ref, ":")[0] {
			t.Fatalf("new generation kept old ref prefix: %q %q", a.Ref, b.Ref)
		}
	})

	t.Run("lostAnswer", func(t *testing.T) {
		ls := newLogServer(t, func(call int, p core.LogsPayload) (int, string, bool) {
			if call == 1 {
				return 200, "", true // the server stored them, then the answer was lost
			}
			return 200, "", false
		})
		dir := t.TempDir()
		path := filepath.Join(dir, "app.log")
		writeLines(t, path, "2026-01-02 05:00:00 [info] app: hello")
		opts := Options{
			Version: "3.2.70", StatePath: filepath.Join(dir, "logship.json"),
			Sources: []FileSource{{Name: "app", Path: path, Prefix: "a", Part: "app"}},
			Auth:    testAuth(ls, "tok", "manage"),
		}
		s := New(opts)
		s.collect(context.Background(), false)
		if s.sendOnce(context.Background()) {
			t.Fatal("lost answer was treated as success")
		}
		if len(s.pending) != 1 {
			t.Fatalf("pending after lost answer = %d", len(s.pending))
		}
		if _, err := os.Stat(opts.StatePath); !os.IsNotExist(err) {
			t.Fatalf("state advanced after lost answer: %v", err)
		}
		if !s.sendOnce(context.Background()) {
			t.Fatal("retry after lost answer failed")
		}
		calls := ls.all()
		if len(calls) != 2 {
			t.Fatalf("lost answer calls = %d", len(calls))
		}
		if calls[0].Body.Lines[0].Ref != calls[1].Body.Lines[0].Ref {
			t.Fatal("retry after a lost answer changed the ref")
		}
		if len(s.pending) != 0 {
			t.Fatalf("pending after success = %d", len(s.pending))
		}
	})

	t.Run("backoff", func(t *testing.T) {
		ls := newLogServer(t, func(call int, p core.LogsPayload) (int, string, bool) {
			if call <= 5 {
				return 500, "", false
			}
			return 200, "", false
		})
		dir := t.TempDir()
		path := filepath.Join(dir, "app.log")
		writeLines(t, path, "2026-01-02 06:00:00 [info] app: retry me")
		clock := time.Unix(2000, 0)
		opts := Options{
			Version: "3.2.70", StatePath: filepath.Join(dir, "logship.json"),
			Sources:    []FileSource{{Name: "app", Path: path, Prefix: "a", Part: "app"}},
			Auth:       testAuth(ls, "tok", "manage"),
			Now:        func() time.Time { return clock },
			MinGap:     13 * time.Millisecond,
			RetryFirst: 7 * time.Millisecond,
			RetryMax:   30 * time.Millisecond,
		}
		s := New(opts)
		s.collect(context.Background(), false)
		wants := []time.Duration{
			7 * time.Millisecond, 14 * time.Millisecond, 28 * time.Millisecond,
			30 * time.Millisecond, 30 * time.Millisecond,
		}
		for i, want := range wants {
			if s.sendOnce(context.Background()) {
				t.Fatalf("failure %d was treated as success", i+1)
			}
			if got := s.nextSend.Sub(clock); got != want {
				t.Fatalf("backoff %d = %v, want %v", i+1, got, want)
			}
			if s.failures != i+1 {
				t.Fatalf("failures = %d, want %d", s.failures, i+1)
			}
		}
		// maybeSend respects the wait; advancing the clock allows the next try, which succeeds.
		before := len(ls.all())
		clock = clock.Add(29 * time.Millisecond)
		s.maybeSend(context.Background())
		if len(ls.all()) != before {
			t.Fatal("maybeSend sent before its back-off wait")
		}
		clock = clock.Add(time.Millisecond)
		s.maybeSend(context.Background())
		if len(ls.all()) != before+1 || s.failures != 0 {
			t.Fatalf("maybeSend after wait: calls=%d failures=%d", len(ls.all()), s.failures)
		}
		if got := s.nextSend.Sub(clock); got != opts.MinGap {
			t.Fatalf("normal gap = %v, want %v", got, opts.MinGap)
		}
		if retryDelay(1, 5*time.Second, 15*time.Minute) != 5*time.Second ||
			retryDelay(99, 5*time.Second, 15*time.Minute) != 15*time.Minute {
			t.Fatal("default back-off does not stay within 5 s to 15 min")
		}
	})

	t.Run("service", func(t *testing.T) {
		dir := t.TempDir()
		gen, off := "", int64(0)
		s := New(Options{
			Version: "3.2.70", StatePath: filepath.Join(dir, "logship.json"),
			Service: &ServiceSource{
				Name: "service", Part: "vpn",
				Read: func(ctx context.Context, g string, o int64) ([]RemoteLine, error) {
					gen, off = g, o
					return []RemoteLine{{Gen: "sabc123", Offset: 40, At: 2000, Text: "[info] vpn: connected"}}, nil
				},
			},
			Auth: func() Auth { return Auth{} },
		})
		s.collect(context.Background(), true)
		if gen != "" || off != 0 {
			t.Fatalf("first service read at %q:%d", gen, off)
		}
		if len(s.pending) != 1 {
			t.Fatalf("service pending = %d", len(s.pending))
		}
		p := s.pending[0]
		if p.Line.Ref != "sabc123:40" || p.Line.Level != Info || p.Line.Part != "vpn" || p.Line.Text != "vpn: connected" {
			t.Fatalf("service line = %+v", p.Line)
		}
		s.collect(context.Background(), true)
		if gen != "sabc123" || off != 40 {
			t.Fatalf("second service read at %q:%d", gen, off)
		}
	})
}

func TestForgetDoesNotBlockOnServiceRead(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	s := New(Options{
		StatePath: filepath.Join(t.TempDir(), "state.json"),
		Service: &ServiceSource{
			Name: "vpn-service",
			Part: "vpn",
			Read: func(_ context.Context, _ string, _ int64) ([]RemoteLine, error) {
				close(started)
				<-release
				return []RemoteLine{{Gen: "g1", Offset: 10, Text: "old line"}}, nil
			},
		},
		Now: func() time.Time { return time.Unix(1_700_000_000, 0) },
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.collect(context.Background(), true)
	}()
	<-started
	forgetDone := make(chan struct{})
	go func() {
		defer close(forgetDone)
		s.Forget()
	}()
	select {
	case <-forgetDone:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("Forget blocked while svc.Read was in progress")
	}
	close(release)
	<-done
	s.mu.Lock()
	n := len(s.pending)
	s.mu.Unlock()
	if n != 0 {
		t.Fatalf("stale lines appended after Forget(): %d", n)
	}
}
