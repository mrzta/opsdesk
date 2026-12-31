package linux

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"wintray/internal/core"
	"wintray/internal/safe"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

const (
	maxState = 256 << 10
	notThere = "The VPN part of this app is not running."
)

// Place is the folder of the service's data, and the socket that the app asks it on.
func Place() (dir, socket string) {
	dir = "/var/lib/opsdesk-vpn-client"
	if common := os.Getenv("SNAP_COMMON"); common != "" {
		dir = common
	}
	return filepath.Join(dir, "data"), filepath.Join(dir, "run", "service.sock")
}

type files struct{ dir string }

func (f files) Load() (s machine.State, err error) {
	path := filepath.Join(f.dir, "state.json")
	h, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return s, err
	}
	data, err := io.ReadAll(io.LimitReader(h, maxState))
	h.Close()
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil { // start again without a tunnel, but keep the file for whoever looks into it
		logLine("[error] the state is damaged and set aside: %v", errors.Join(err, os.Rename(path, path+".damaged")))
		return machine.State{}, nil
	}
	return s, nil
}

// Save writes so that a power cut leaves the old state or the new one, never half.
func (f files) Save(s machine.State) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	path := filepath.Join(f.dir, "state.json")
	h, err := os.OpenFile(path+".new", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = h.Write(data)
	if err = errors.Join(err, h.Sync(), h.Close()); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// logLine goes to the system's journal. Keys never reach it: nothing that holds one is printed.
func logLine(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%.1000s\n", strings.NewReplacer("\r", " ", "\n", " ").Replace(fmt.Sprintf(format, a...)))
}

// other is WireGuard outside this app, like wg-quick. It is found, so that one key is not used twice, and never touched.
type other struct{}

func (other) Find(server string) (*machine.OldTunnel, error) { return elsewhere(server) }
func (other) Stop(machine.OldTunnel) error {
	return errors.New("another WireGuard connection to this server is on. Switch it off first")
}
func (other) Start(machine.OldTunnel) error  { return nil }
func (other) Manual(machine.OldTunnel) error { return nil }

// Run is the service, until it is told to stop.
func Run() error {
	if os.Geteuid() != 0 {
		return errors.New("the system starts this, as root")
	}
	dir, socket := Place()
	// The folder around both is open, or the app could not reach the socket. Only the data is closed.
	if err := errors.Join(os.MkdirAll(filepath.Dir(dir), 0o755), os.MkdirAll(dir, 0o700), os.Chmod(dir, 0o700), os.MkdirAll(filepath.Dir(socket), 0o755)); err != nil {
		return err
	}
	keep := filepath.Join(filepath.Dir(dir), "keep") // an update replaces this program: tunnel and rules stay meanwhile
	_ = os.Remove(keep)
	f := files{dir}
	state, err := f.Load()
	if err != nil {
		return fmt.Errorf("the state could not be read: %w", err)
	}
	if !state.Want { // else what a crash or an update left is replaced, without a moment in between
		if err := Clear(); err != nil {
			logLine("[warn] something from before could not be taken away: %v", err)
		}
	}
	engine := &Engine{Log: logLine, DNS: Resolved{}}
	m := &machine.Machine{Engine: engine, Official: other{}, Store: f, Now: time.Now, Log: logLine}
	if err := m.Start(); err != nil {
		return fmt.Errorf("the state could not be read: %w", err)
	}
	answer := func(r wire.Request) (out wire.Response) {
		err := safe.Call(logLine, "request", func() error {
			switch r.Op {
			case wire.OpInstall:
				out = m.Handle(wire.Request{Op: wire.OpStatus})
				if !Packaged() {
					out.Error = "This app does not update itself."
				} else if err := UpdateNow(); err != nil {
					out.Error = err.Error()
				}
			case wire.OpTry:
				out = m.Handle(wire.Request{Op: wire.OpStatus})
				found := engine.FindLeaks()
				out.Leaks = &found
			default:
				out = m.Handle(r)
			}
			return nil
		})
		if err != nil {
			return wire.Response{Error: "The VPN part of this app ran into a fault. Its protection stays on. Try again."}
		}
		if out.Status != nil {
			out.Status.Version, out.Status.Here = core.Version, serverHere()
		}
		return out
	}
	_ = os.Remove(socket)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o666); err != nil { // who may ask is looked at below, for each one
		return err
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go safe.Loop(logLine, "home network", stop, func() { engine.home.watch(stop) })
	go safe.Loop(logLine, "socket", stop, func() { serve(l, answer) })
	go func() {
		defer close(stopped)
		safe.Loop(logLine, "tick", stop, func() {
			for {
				m.Tick()
				select {
				case <-stop:
					return
				case <-time.After(time.Second):
				}
			}
		})
	}()
	logLine("started, version %s", core.Version)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, unix.SIGTERM, unix.SIGINT)
	<-signals
	close(stop)
	l.Close()
	<-stopped
	// Only Disconnect opens this PC. A person who wants to be connected keeps the tunnel and the rules: through a shutdown, where the
	// network is there for some seconds more, through an update (the hook's file says so too), and when the service is stopped by hand.
	// They are in the kernel, so a restart of the PC without this service ends them, and so does the hook that removes the app.
	_, update := os.Stat(keep)
	if st := m.Handle(wire.Request{Op: wire.OpStatus}).Status; update == nil || st != nil && st.Want {
		logLine("stopped: the VPN and its rules stay as they are")
		return nil
	}
	m.Stop()
	if err := Clear(); err != nil {
		logLine("[warn] something could not be taken away: %v", err)
	}
	logLine("stopped")
	return nil
}

func serve(l *net.UnixListener, answer func(wire.Request) wire.Response) {
	slots := make(chan struct{}, 8) // more callers wait
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return
		}
		// Who may not ask is told so at once, and takes no slot: else eight callers that say nothing would keep everybody out.
		uid, err := caller(c)
		if err == nil && !allowed(uid) {
			err = errors.New("Only an administrator of this PC can change its VPN.")
		}
		if err != nil {
			go refuse(c, err)
			continue
		}
		slots <- struct{}{}
		go func() {
			defer func() { <-slots }()
			defer safe.Recover(logLine, "request")
			wire.Serve(c, answer)
		}()
	}
}

// refuse says no without reading what was asked.
func refuse(c net.Conn, why error) {
	defer c.Close()
	if c.SetDeadline(time.Now().Add(2*time.Second)) == nil {
		wire.Write(c, wire.Response{Error: why.Error()})
	}
}

func caller(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var who *unix.Ucred
	var got error
	if err := raw.Control(func(fd uintptr) { who, got = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || got != nil {
		return 0, errors.Join(err, got)
	}
	return int(who.Uid), nil
}

// allowed: root, and those who can become root anyway. The VPN of a PC is for all who use it, so not everybody may change it.
func allowed(uid int) bool {
	if uid == 0 {
		return true
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return false
	}
	text, err := os.ReadFile("/etc/group")
	if err != nil {
		return false
	}
	return inGroup(string(text), u.Username, u.Gid)
}

func inGroup(groups, name, gid string) bool {
	for line := range strings.Lines(groups) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) == 4 && (f[0] == "sudo" || f[0] == "admin" || f[0] == "wheel") && (f[2] == gid || slices.Contains(strings.Split(f[3], ","), name)) {
			return true
		}
	}
	return false
}

// Ask sends one request to the service. It has to be root who answers.
func Ask(r wire.Request) (wire.Response, error) {
	var out wire.Response
	_, socket := Place()
	c, err := net.DialTimeout("unix", socket, 3*time.Second)
	if err != nil {
		return out, errors.New(notThere)
	}
	defer c.Close()
	if uid, err := caller(c.(*net.UnixConn)); err != nil || uid != 0 {
		return out, errors.New(notThere)
	}
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	if err := wire.Write(c, r); err != nil {
		return out, errors.New("The VPN part of this app did not take the request.")
	}
	if err := wire.Read(c, &out); err != nil {
		return out, errors.New("The VPN part of this app did not answer.")
	}
	return out, nil
}
