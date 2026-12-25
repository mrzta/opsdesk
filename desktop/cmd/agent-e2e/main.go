//go:build e2e && linux

// agent-e2e runs the real agent against a Linux stand-in for a Windows PC. It is only
// built by devtools/agent-e2e.sh and is never part of the tray app.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"wintray/internal/agent"
	"wintray/internal/core"
)

type e2eSystem struct {
	root    string
	actions string
	mu      sync.Mutex
}

func (s *e2eSystem) Local(p string) string {
	rel := ""
	if len(p) > 3 {
		rel = p[3:]
	}
	rel = strings.ReplaceAll(rel, "\\", "/")
	return filepath.Join(s.root, filepath.FromSlash(rel))
}

func (s *e2eSystem) IsLink(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

func (s *e2eSystem) Drives() []string { return []string{"C:"} }

func (s *e2eSystem) Hello() map[string]any {
	return map[string]any{
		"computer":        "e2e-pc",
		"edition":         "Linux e2e",
		"version":         "1.0",
		"user":            "e2e",
		"is_admin":        false,
		"restart_pending": false,
	}
}

func (s *e2eSystem) Metrics() map[string]any {
	root := map[string]any{
		"mount": "C:", "device": "C:", "total": 1_000_000, "used": 250_000, "free": 750_000, "pct": 25.0,
	}
	return map[string]any{
		"schema": 1,
		"ts":     time.Now().Unix(),
		"host": map[string]any{
			"name": "e2e-pc", "os": "Linux e2e", "vcpus": 2, "ram_total": 8_000_000_000, "uptime": 1234,
		},
		"cpu": 42.5,
		"mem": map[string]any{"used": 2_000_000_000, "total": 8_000_000_000, "pct": 25.0},
		"disk": map[string]any{
			"root": root, "worst": root, "mounts": []map[string]any{root},
		},
		"network":   map[string]any{"rx_bytes": 12_345, "tx_bytes": 6_789},
		"processes": []map[string]any{{"name": "e2e", "cpu": 1.5, "mem": 1000}},
	}
}

func (s *e2eSystem) record(line string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.actions, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, line)
	return err
}

func (s *e2eSystem) Power(restart bool, delay int) error {
	what := "shutdown"
	if restart {
		what = "restart"
	}
	return s.record(fmt.Sprintf("%s %d", what, delay))
}

func (s *e2eSystem) CancelPower() error { return s.record("cancel") }
func (s *e2eSystem) Lock() error        { return s.record("lock") }

func (s *e2eSystem) Recycle(p string) error { return os.RemoveAll(p) }

func (s *e2eSystem) OpenTerminal(cols, rows int) (agent.Terminal, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("sh")
	cmd.Stdout = w
	cmd.Stderr = w
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		r.Close()
		w.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		r.Close()
		w.Close()
		return nil, err
	}
	w.Close()
	t := &shTerminal{cmd: cmd, in: in, out: r, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		t.code = cmd.ProcessState.ExitCode()
		close(t.done)
	}()
	return t, nil
}

type shTerminal struct {
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *os.File
	done   chan struct{}
	once   sync.Once
	code   int
	closed bool
}

func (t *shTerminal) Read(p []byte) (int, error)  { return t.out.Read(p) }
func (t *shTerminal) Write(p []byte) (int, error) { return t.in.Write(p) }
func (t *shTerminal) Resize(int, int) error       { return nil }
func (t *shTerminal) Wait() int                   { <-t.done; return t.code }
func (t *shTerminal) Close() error {
	t.once.Do(func() {
		if t.cmd.Process != nil {
			_ = syscall.Kill(-t.cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = t.in.Close()
		<-t.done
		_ = t.out.Close()
	})
	return nil
}

func main() {
	server := flag.String("server", "", "server base URL")
	token := flag.String("token", "", "manage app token")
	root := flag.String("root", "", "folder shown as C:")
	logPath := flag.String("log", "", "agent log file")
	actions := flag.String("actions", "", "where power and lock calls are recorded")
	flag.Parse()
	if *server == "" || *token == "" || *root == "" {
		fmt.Fprintln(os.Stderr, "agent-e2e: --server, --token and --root are required")
		os.Exit(2)
	}
	if err := os.MkdirAll(*root, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	core.AllowPlainHTTPForTest()
	client, err := core.New(core.Settings{Address: *server}, *token)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent-e2e:", err)
		os.Exit(1)
	}
	if *actions == "" {
		*actions = filepath.Join(filepath.Dir(*root), "actions.log")
	}
	a := &agent.Agent{
		Client: client,
		Sys:    &e2eSystem{root: *root, actions: *actions},
		Log:    &agent.Log{Path: *logPath},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = a.Run(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "agent-e2e:", err)
		os.Exit(1)
	}
}
