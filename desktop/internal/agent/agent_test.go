package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wintray/internal/core"
	"wintray/internal/winupd"
)

const token = "odk_agent-test-token"

func TestMain(m *testing.M) {
	backoff = func(int) time.Duration { return 10 * time.Millisecond }
	metricsFirst = 10 * time.Millisecond
	updatesFirst = time.Hour
	updatesEvery = time.Hour
	updatesPoll = time.Hour
	os.Exit(m.Run())
}

type fakeTerm struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	once   sync.Once
	closed chan struct{}
}

func (t *fakeTerm) Read(p []byte) (int, error) { return t.r.Read(p) }
func (t *fakeTerm) Write(p []byte) (int, error) {
	go t.w.Write(append([]byte("echo:"), p...))
	return len(p), nil
}
func (t *fakeTerm) Resize(int, int) error { return nil }
func (t *fakeTerm) Wait() int             { <-t.closed; return 7 }
func (t *fakeTerm) Close() error {
	t.once.Do(func() { t.w.Close(); close(t.closed) })
	return nil
}

type fakeSys struct {
	System  // the calls these tests never make stay nil
	root    string
	mu      sync.Mutex
	terms   []*fakeTerm
	power   []int
	gone    []string
	updates *fakeUpdates
}

func (f *fakeSys) Local(p string) string {
	return filepath.Join(f.root, strings.ReplaceAll(p[3:], `\`, "/"))
}
func (f *fakeSys) IsLink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode()&os.ModeSymlink != 0
}
func (f *fakeSys) Recycle(p string) error  { f.gone = append(f.gone, p); return os.RemoveAll(p) }
func (f *fakeSys) Metrics() map[string]any { return map[string]any{"schema": 1} }
func (f *fakeSys) Drives() []string        { return []string{"C:", "D:"} }
func (f *fakeSys) Power(_ bool, d int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.power = append(f.power, d)
	return nil
}
func (f *fakeSys) OpenTerminal(int, int) (Terminal, error) {
	r, w := io.Pipe()
	t := &fakeTerm{r: r, w: w, closed: make(chan struct{})}
	f.mu.Lock()
	f.terms = append(f.terms, t)
	f.mu.Unlock()
	return t, nil
}

type fakeUpdates struct {
	mu         sync.Mutex
	present    bool
	status     *winupd.Progress
	record     winupd.Record
	readErr    error
	installErr error
	installed  [][]string
}

func (f *fakeUpdates) Read(context.Context, bool) (winupd.Record, error) {
	if f.readErr != nil {
		return winupd.Record{}, f.readErr
	}
	return f.record, nil
}
func (f *fakeUpdates) Service() (bool, *winupd.Progress) { return f.present, f.status }
func (f *fakeUpdates) Install(ids []string) error {
	if f.installErr != nil {
		return f.installErr
	}
	f.mu.Lock()
	f.installed = append(f.installed, append([]string(nil), ids...))
	f.mu.Unlock()
	return nil
}

type reply struct {
	OK     bool           `json:"ok"`
	Error  string         `json:"error"`
	Result map[string]any `json:"result"`
}

// server is a small stand-in: each stream sends what is pushed on the current feed.
type server struct {
	t       *testing.T
	mu      sync.Mutex
	feeds   chan chan string
	feed    chan string
	results map[string][]reply
	up      map[string]*bytes.Buffer
	down    map[string][][]byte
	cutAt   int // cut the connection at this download piece
	metrics int
	updates int
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+token {
		w.WriteHeader(401)
		return
	}
	id := filepath.Base(r.URL.Path)
	switch {
	case r.URL.Path == "/api/agent/stream":
		feed := make(chan string, 64)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		s.feeds <- feed
		for {
			select {
			case <-r.Context().Done():
				return
			case msg, ok := <-feed:
				if !ok {
					return
				}
				io.WriteString(w, msg)
				w.(http.Flusher).Flush()
			}
		}
	case strings.HasPrefix(r.URL.Path, "/api/agent/result/"):
		var rep reply
		json.NewDecoder(r.Body).Decode(&rep)
		s.mu.Lock()
		s.results[id] = append(s.results[id], rep)
		s.mu.Unlock()
	case strings.HasPrefix(r.URL.Path, "/api/agent/data/"):
		seq, _ := strconv.Atoi(r.URL.Query().Get("seq"))
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.Method == http.MethodPost {
			if s.up[id] == nil {
				s.up[id] = &bytes.Buffer{}
			}
			io.Copy(s.up[id], r.Body)
			return
		}
		if s.cutAt > 0 && seq == s.cutAt {
			panic(http.ErrAbortHandler)
		}
		if seq >= len(s.down[id]) {
			w.WriteHeader(204)
			return
		}
		w.Write(s.down[id][seq])
	case r.URL.Path == "/api/agent/metrics":
		s.mu.Lock()
		s.metrics++
		s.mu.Unlock()
	case r.URL.Path == "/api/agent/updates":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.mu.Lock()
		s.updates++
		s.mu.Unlock()
	default:
		s.t.Errorf("unexpected %s", r.URL.Path)
	}
}

func (s *server) send(event string, v any) {
	raw, _ := json.Marshal(v)
	s.feed <- fmt.Sprintf("event: %s\ndata: %s\n\n", event, raw)
}

func (s *server) job(id, op string, in any) {
	s.send("job", map[string]any{"id": id, "op": op, "input": in})
}

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (s *server) result(id string) reply {
	s.t.Helper()
	var rep reply
	wait(s.t, "result of "+id, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.results[id]) == 0 {
			return false
		}
		rep = s.results[id][0]
		return true
	})
	return rep
}

func setup(t *testing.T) (*server, *fakeSys, *Agent, context.CancelFunc, chan error) {
	t.Helper()
	s := &server{t: t, feeds: make(chan chan string, 8), results: map[string][]reply{}, up: map[string]*bytes.Buffer{}, down: map[string][][]byte{}}
	hs := httptest.NewUnstartedServer(s)
	hs.Config.ErrorLog = log.New(io.Discard, "", 0)
	hs.StartTLS()
	sum := sha256.Sum256(hs.Certificate().Raw)
	client, err := core.New(core.Settings{Address: hs.URL, PinSHA256: fmt.Sprintf("%X", sum)}, token)
	if err != nil {
		t.Fatal(err)
	}
	sys := &fakeSys{root: t.TempDir(), updates: &fakeUpdates{present: true, record: winupd.Record{OK: true, Edition: "Windows 11 Pro", Build: "24H2", Waiting: []winupd.Waiting{{ID: "upd-1", Title: "Security Update", Kind: "security"}}}}}
	a := &Agent{Client: client, Sys: sys, Updates: sys.updates, Log: &Log{Path: filepath.Join(t.TempDir(), "agent.log")}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		hs.CloseClientConnections()
		hs.Close()
	})
	s.feed = <-s.feeds
	return s, sys, a, cancel, done
}

func TestJobsAndFiles(t *testing.T) {
	s, sys, a, _, _ := setup(t)
	orig := filepath.Join(sys.root, "a.txt")
	os.WriteFile(orig, []byte("original"), 0o600)

	// Wrong order: events for a job that has not arrived do nothing.
	s.send("input", map[string]any{"id": "j1", "data": "aGk="})
	s.send("cancel", map[string]any{"id": "j1"})
	s.job("j1", "power.restart", map[string]any{"delay": 0})
	s.job("j1", "power.restart", nil) // replayed
	s.job("j2", "shell.run", map[string]any{"cmd": "calc"})
	s.job("../x", "lock", nil)
	s.job("j3", "power.shutdown", map[string]any{"delay": 1})
	if r := s.result("j1"); !r.OK {
		t.Fatal(r)
	}
	if r := s.result("j2"); r.OK || !strings.Contains(r.Error, "does not know") {
		t.Fatal(r)
	}
	s.result("j3")
	// Before the first check there is no record: an empty one must not replace the server's.
	if err := (&Agent{}).postInstallStatus(context.Background(), true, &winupd.Progress{State: "done"}); err != nil {
		t.Fatal(err)
	}

	s.down["w1"] = [][]byte{[]byte("new "), []byte("content")}
	s.job("w1", "files.write", map[string]any{"path": `C:\a.txt`, "size": 11})
	if r := s.result("w1"); !r.OK {
		t.Fatal(r)
	}
	s.job("r1", "files.read", map[string]any{"path": `c:/a.txt`})
	if r := s.result("r1"); !r.OK || s.up["r1"].String() != "new content" {
		t.Fatal(r)
	}

	// Too big: more than announced, and a piece over 1 MB. The file stays.
	s.down["w2"] = [][]byte{[]byte("far too long")}
	s.down["w3"] = [][]byte{make([]byte, pieceSize+1)}
	s.job("w2", "files.write", map[string]any{"path": `C:\a.txt`, "size": 3})
	s.job("w3", "files.write", map[string]any{"path": `C:\a.txt`})
	if s.result("w2").OK || s.result("w3").OK {
		t.Fatal("too big was accepted")
	}
	// Cut connection half way.
	s.mu.Lock()
	s.cutAt, s.down["w4"] = 1, [][]byte{[]byte("half")}
	s.mu.Unlock()
	s.job("w4", "files.write", map[string]any{"path": `C:\a.txt`})
	if s.result("w4").OK {
		t.Fatal("cut write succeeded")
	}
	left, _ := os.ReadDir(sys.root)
	if got, _ := os.ReadFile(orig); string(got) != "new content" || len(left) != 1 {
		t.Fatalf("original %q, %d files", got, len(left))
	}

	// Links are not followed on delete.
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "keep"), []byte("k"), 0o600)
	if err := os.Symlink(outside, filepath.Join(sys.root, "link")); err != nil {
		t.Fatal(err)
	}
	s.job("d1", "files.delete", map[string]any{"path": `C:\link\keep`})
	s.job("d2", "files.delete", map[string]any{"path": `C:\link`})
	s.job("d3", "files.delete", map[string]any{"path": `C:\`})
	s.job("d4", "files.delete", map[string]any{"path": `\\server\share`})
	if s.result("d1").OK || !s.result("d2").OK || s.result("d3").OK || s.result("d4").OK {
		t.Fatal("delete rules")
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil || len(sys.gone) != 0 {
		t.Fatal("followed a link")
	}

	s.job("m1", "files.mkdir", map[string]any{"path": `C:\dir`})
	s.result("m1")
	s.job("m2", "files.rename", map[string]any{"path": `C:\dir`, "to": `C:\a.txt`})
	s.job("l1", "files.list", map[string]any{"path": `C:\`})
	if s.result("m2").OK || len(s.result("l1").Result["entries"].([]any)) != 2 {
		t.Fatal("rename over a file, or list")
	}
	s.job("l0", "files.list", map[string]any{"path": ""})
	drives := s.result("l0")
	if !drives.OK || len(drives.Result["entries"].([]any)) != 2 {
		t.Fatal("drives", drives)
	}
	entry := drives.Result["entries"].([]any)[0].(map[string]any)
	if entry["name"] != "C:" || entry["type"] != "dir" {
		t.Fatal("drive entry", entry)
	}
	s.job("r2", "files.read", map[string]any{"path": `C:\a.txt`, "offset": 4})
	if r := s.result("r2"); !r.OK || s.up["r2"].String() != "content" || r.Result["size"] != float64(7) {
		t.Fatal("offset read", r)
	}
	wait(t, "metrics", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.metrics > 0 })

	// Windows updates: service missing is refused clearly; a job carries only ids; a check sends
	// the record only while managing is switched on.
	sys.updates.present = false
	s.job("u1", "updates.install", map[string]any{"ids": []string{"upd-1"}})
	if r := s.result("u1"); r.OK || !strings.Contains(r.Error, "Windows' own settings") {
		t.Fatal("service missing:", r)
	}
	sys.updates.present = true
	s.job("u2", "updates.install", map[string]any{"ids": []string{"upd-1"}, "path": `C:\x`})
	if r := s.result("u2"); r.OK || !strings.Contains(r.Error, "only update ids") {
		t.Fatal("extra option accepted:", r)
	}
	s.job("u3", "updates.install", map[string]any{"ids": []string{"upd-1"}})
	if r := s.result("u3"); !r.OK {
		t.Fatal("install job:", r)
	}
	sys.updates.mu.Lock()
	installed := len(sys.updates.installed) == 1 && strings.Join(sys.updates.installed[0], ",") == "upd-1"
	sys.updates.mu.Unlock()
	if !installed {
		t.Fatal("update ids not passed on")
	}
	s.job("u4", "updates.check", nil)
	if r := s.result("u4"); !r.OK || r.Result["can_install"] != true || r.Result["app"] != core.Version {
		t.Fatal("check job:", r)
	}
	wait(t, "updates record", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.updates > 0 })

	s.mu.Lock()
	defer s.mu.Unlock()
	sys.mu.Lock()
	defer sys.mu.Unlock()
	if len(s.results["j1"]) != 1 || fmt.Sprint(sys.power) != "[60 30]" && fmt.Sprint(sys.power) != "[30 60]" {
		t.Fatal("replay ran again, or delay not bounded", sys.power)
	}
	logged, _ := os.ReadFile(a.Log.Path)
	if !strings.Contains(string(logged), `C:\a.txt`) || strings.Contains(string(logged), "new content") || strings.Contains(string(logged), token) {
		t.Fatal("log:", string(logged))
	}
}

func TestTerminalsStreamsAndStop(t *testing.T) {
	s, sys, a, cancel, done := setup(t)
	term := func(i int) *fakeTerm {
		wait(t, "terminal", func() bool { sys.mu.Lock(); defer sys.mu.Unlock(); return len(sys.terms) > i })
		sys.mu.Lock()
		defer sys.mu.Unlock()
		return sys.terms[i]
	}
	dead := func(f *fakeTerm) {
		t.Helper()
		select {
		case <-f.closed:
		case <-time.After(3 * time.Second):
			t.Fatal("terminal not killed")
		}
	}
	s.job("t1", "term.open", map[string]any{"cols": 80, "rows": 24})
	first := term(0)
	s.send("input", map[string]any{"id": "t1", "data": base64.StdEncoding.EncodeToString([]byte("dir"))})
	wait(t, "output", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.up["t1"] != nil && s.up["t1"].String() == "echo:dir"
	})
	s.job("t2", "term.open", nil)
	second := term(1)
	s.job("t3", "term.open", nil)
	if r := s.result("t3"); r.OK || !strings.Contains(r.Error, "Two terminals") {
		t.Fatal(r)
	}
	s.send("cancel", map[string]any{"id": "t1"})
	dead(first)
	if s.result("t1").OK {
		t.Fatal("cancelled job succeeded")
	}

	// A second stream: the old one's jobs end, and its ids are never run again.
	close(s.feed)
	dead(second)
	s.feed = <-s.feeds
	s.job("t2", "term.open", nil)
	s.job("t4", "term.open", nil)
	third := term(2)

	cancel() // Stop managing
	dead(third)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	done <- nil
	if len(sys.terms) != 3 || a.running != 0 {
		t.Fatal(len(sys.terms), a.running)
	}
}

func TestRefusedTokenRedirectsAndPaths(t *testing.T) {
	hs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/stream" {
			w.WriteHeader(401)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer hs.Close()
	sum := sha256.Sum256(hs.Certificate().Raw)
	client, err := core.New(core.Settings{Address: hs.URL, PinSHA256: fmt.Sprintf("%X", sum)}, token)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a := &Agent{Client: client, Sys: &fakeSys{}}
	if err := a.Run(ctx); !errors.Is(err, core.ErrRefused) {
		t.Fatal(err)
	}
	if err := a.post(ctx, "/api/agent/metrics", "application/json", []byte("{}")); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatal("redirect followed:", err)
	}
	if _, err := client.AgentRequest(ctx, "POST", "/api/v1/ops/x", "", nil); err == nil {
		t.Fatal("left /api/agent/")
	}
	// Without the pin the self-signed certificate is not trusted.
	plainClient, _ := core.New(core.Settings{Address: hs.URL}, token)
	var certErr *core.CertError
	if _, err := plainClient.AgentRequest(ctx, "GET", "/api/agent/stream", "", nil); !errors.As(err, &certErr) {
		t.Fatal(err)
	}

	for in, want := range map[string]string{`c:/Users//me/./x`: `C:\Users\me\x`, `C:\`: `C:\`, `D:\a b\.ssh`: `D:\a b\.ssh`, `C:\console\com10`: `C:\console\com10`} {
		if got, err := CleanPath(in); err != nil || got != want {
			t.Error(in, got, err)
		}
	}
	for _, bad := range []string{"", "x", `C:`, `C:x`, `\x`, `\\srv\s`, `//srv/s`, `\\?\C:\x`, `\\.\pipe\x`, `C:\a\..\b`, `C:\a:stream`, `C:\x::$DATA`,
		`C:\NUL`, `C:\con.txt`, `C:\a\LPT1 .log`, `C:\COM¹`, `C:\a.`, `C:\a `, `C:\...`, `C:\*`, "C:\\a\x00b", `1:\x`} {
		if got, err := CleanPath(bad); err == nil {
			t.Error("accepted", bad, got)
		}
	}
}
