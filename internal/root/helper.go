// Package root is the part of OpsDesk that runs as root. It alone changes WireGuard, the firewall, DNS, the
// certificates and the server's own settings. The web interface has no rights and asks it over a socket: each
// request is one of the fixed commands below, whose arguments are checked here again. Programs are run with a list
// of arguments, never through a shell, and a change that fails is taken back.
package root

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Helper is where everything is. The sandbox and the tests put it elsewhere.
type Helper struct {
	Etc        string   // server.conf, links/, dnsmasq.conf, cert.conf, Cloudflare's keys
	WG         string   // WireGuard's own files
	State      string   // what the web interface and this package keep
	Run        string   // gone after a restart
	Log        string   // actions.log, system.log
	Proc       string   // the kernel's /proc
	Sys        string   // its switches, /proc/sys
	Resolv     string   // which DNS this server asks itself
	Tools      []string // the folders programs are taken from
	Cloudflare string   // its API
	CheckIP    string   // answers with the address it is asked from
	DNSPort    int
	Verify     time.Duration // how long a restarted WireGuard gets to be back

	Web   http.RoundTripper                        // the way to the blocklists
	Stand func(stdin string, argv []string) result // in for every program, in a test
	later sync.WaitGroup
}

// New is the helper in the container.
func New() *Helper {
	return &Helper{
		Etc: "/etc/opsdesk-vpn", WG: "/etc/wireguard", State: "/var/lib/opsdesk-vpn", Run: "/run",
		Log: "/var/log/opsdesk-vpn", Proc: "/proc", Sys: "/proc/sys", Resolv: "/etc/resolv.conf",
		Tools:      []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/lib/opsdesk-vpn/bin"},
		Cloudflare: "https://api.cloudflare.com/client/v4", CheckIP: "https://checkip.amazonaws.com",
		Web:     &http.Transport{DisableKeepAlives: true}, // without a proxy, whatever the environment says
		DNSPort: 53, Verify: 10 * time.Second,
	}
}

// Call is one command that runs. It reads the server's settings afresh, so nothing is shared between two of them.
type Call struct {
	*Helper
	in     io.Reader
	out    bytes.Buffer
	server map[string]string // server.conf
	iface  string
	zone   string // the main internal domain, or ""
}

type command struct {
	run     func(*Call, []string) error
	changes bool // runs alone, under the lock
}

// Each part has its commands in its own file.
var commands = func() map[string]command {
	all := map[string]command{"list": {run: (*Call).cmdList}, "snapshot": {run: (*Call).cmdSnapshot}}
	for _, part := range []map[string]command{
		deviceCommands, backupCommands, serverCommands, networkCommands, dnsCommands, dnsServerCommands, certCommands,
	} {
		maps.Copy(all, part)
	}
	return all
}()

// Do runs one command and returns what it answers.
func (h *Helper) Do(argv []string, in io.Reader) ([]byte, error) {
	if len(argv) == 0 || commands[argv[0]].run == nil {
		return nil, die("usage: opsdesk helper {%s} [args]", strings.Join(slices.Sorted(maps.Keys(commands)), ","))
	}
	cmd, c := commands[argv[0]], &Call{Helper: h, in: in}
	if cmd.changes {
		unlock, err := lock(h.lockFile(), true)
		if err != nil {
			return nil, err
		}
		defer unlock()
	}
	if err := c.load(); err != nil {
		return nil, err
	}
	if cmd.changes {
		if err := c.persistZone(); err != nil {
			return nil, err
		}
	}
	if err := cmd.run(c, argv[1:]); err != nil {
		return nil, err
	}
	return c.out.Bytes(), nil
}

func (h *Helper) lockFile() string { return filepath.Join(h.Run, "opsdesk-vpn-helper.lock") }

// load reads the settings and the zone. A command that changes server.conf calls it again.
func (c *Call) load() error {
	c.server = readKV(c.serverConf())
	if c.iface = c.server["INTERFACE"]; c.iface == "" {
		c.iface = "wg0"
	}
	if !ifaceRe.MatchString(c.iface) {
		return die("bad INTERFACE in %s", c.serverConf())
	}
	c.refreshZone()
	return nil
}

// answer is the command's result, as JSON.
func (c *Call) answer(v any) error {
	enc := json.NewEncoder(&c.out)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// refusal is an error whose text is written for the person who asked.
type refusal string

func (r refusal) Error() string { return string(r) }

func die(format string, args ...any) error { return refusal(fmt.Sprintf(format, args...)) }

// nothingChanged says so about a failure that was taken back. A refusal already says what is wrong.
func nothingChanged(err error) error {
	if r := refusal(""); errors.As(err, &r) {
		return err
	}
	return die("nothing was changed: %v", err)
}

// keepOld saves the old value again when the change fails: what is saved is what runs.
func keepOld[T any](old T, save func(T) error, change func() error) error {
	err := change()
	if err != nil {
		_ = save(old)
	}
	return err
}

// result of a program. One that could not be started or took too long has a code and a reason as well.
type result struct {
	out, err string
	code     int
}

// why it failed, cut to a line for the interface.
func (r result) why() string {
	if text := strings.TrimSpace(r.err); text != "" {
		return tail(text, 300)
	}
	return fmt.Sprintf("exit %d", r.code)
}

func (h *Helper) run(argv ...string) result { return h.runFor(time.Minute, "", argv...) }

// runFor runs a program with a time limit. A secret goes in through stdin or as NAME=value before the program, which
// is its environment, as in a shell; never as an argument.
func (h *Helper) runFor(most time.Duration, stdin string, argv ...string) result {
	env := []string{"PATH=" + strings.Join(h.Tools, ":"), "LANG=C.UTF-8", "TERM=dumb"}
	for strings.Contains(argv[0], "=") {
		env, argv = append(env, argv[0]), argv[1:]
	}
	if h.Stand != nil {
		return h.Stand(stdin, argv)
	}
	path := h.tool(argv[0])
	if path == "" {
		return result{err: argv[0] + " is not installed", code: 127}
	}
	ctx, cancel := context.WithTimeout(context.Background(), most)
	defer cancel()
	var out, errs bytes.Buffer
	cmd := exec.CommandContext(ctx, path, argv[1:]...) //nolint:gosec // a fixed program, its arguments checked
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = "/", strings.NewReader(stdin), &out, &errs
	cmd.Env = env
	cmd.WaitDelay = 2 * time.Second // a program that stays in the background may hold on to its output
	err := cmd.Run()
	r := result{out: out.String(), err: errs.String()}
	switch {
	case ctx.Err() != nil:
		r.code, r.err = 124, fmt.Sprintf("%s took over %s", argv[0], most)
	case cmd.ProcessState == nil:
		r.code, r.err = 127, err.Error()
	default:
		r.code = cmd.ProcessState.ExitCode()
	}
	return r
}

// tool is a program's full path, or "".
func (h *Helper) tool(name string) string {
	for _, dir := range h.Tools {
		path := filepath.Join(dir, name)
		if st, err := os.Stat(path); err == nil && !st.IsDir() {
			return path
		}
	}
	return ""
}

// restartSoon ends the container in 2 seconds, when the answer has gone out. Docker starts it again, and
// WireGuard keeps running meanwhile where it is in the host's network.
func (h *Helper) restartSoon() {
	h.later.Go(func() {
		time.Sleep(2 * time.Second)
		stop(readPID(filepath.Join(h.Run, "opsdesk.pid")))
	})
}

func tail(s string, n int) string { return s[max(0, len(s)-n):] }

// quoted is text from outside in a message.
func quoted(s string) string {
	if len(s) > 80 {
		s = s[:80]
	}
	q := fmt.Sprintf("%q", s)
	return "'" + strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`) + "'"
}
