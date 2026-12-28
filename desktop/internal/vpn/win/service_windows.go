package win

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/safe"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
	"wintray/internal/winupd"
)

const (
	maxLog   = 512 << 10
	maxState = 256 << 10
	// Windows and administrators, nobody else, nothing inherited.
	dataAccess = "O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	// Everybody may read and run the program, only Windows and administrators may change it.
	programAccess = "O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
)

func pipePath() string { return `\\.\pipe\` + brand.This.Pipe }

// programDir is the fixed folder of the service's data, whatever folder the program is in.
func programDir() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", errors.New("the Program Files folder was not found")
	}
	return filepath.Join(base, brand.This.ServiceFolder), nil
}

type files struct{ dir string } // the data folder

func dataFiles() (files, error) {
	dir, err := programDir()
	return files{filepath.Join(dir, "data")}, err
}

func (f files) Load() (s machine.State, err error) {
	path := filepath.Join(f.dir, "state.json")
	h, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, fmt.Errorf("open state.json: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(h, maxState))
	h.Close()
	if err != nil {
		return s, fmt.Errorf("read state.json: %w", err)
	}
	if err := json.Unmarshal(data, &s); err != nil {
		// Damaged: start again without a tunnel, but keep the file for whoever looks into it.
		aside := path + ".damaged"
		if rerr := os.Rename(path, aside); rerr != nil {
			f.log("state.json is damaged (%v) and could not be set aside: %v", err, rerr)
		} else {
			f.log("state.json is damaged (%v); kept as %s, starting without a tunnel", err, filepath.Base(aside))
		}
		return machine.State{}, nil
	}
	return s, nil
}

func (f files) Save(s machine.State) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return replace(filepath.Join(f.dir, "state.json"), data)
}

// replace writes a file so that a power cut leaves the old or the new one, never half.
func replace(path string, data []byte) error {
	tmp := path + ".new"
	h, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = h.Write(data)
	if err = errors.Join(err, h.Sync(), h.Close()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// log keeps one file and one older one. Keys never reach it: nothing that holds one is printed.
var serviceLogMu sync.Mutex

func (f files) log(format string, a ...any) {
	serviceLogMu.Lock()
	defer serviceLogMu.Unlock()
	path := filepath.Join(f.dir, "service.log")
	if st, err := os.Stat(path); err == nil && st.Size() > maxLog/2 {
		_ = os.Rename(path, path+".old")
	}
	h, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer h.Close()
	line := strings.NewReplacer("\r", " ", "\n", " ").Replace(fmt.Sprintf(format, a...))
	fmt.Fprintf(h, "%s %.1000s\n", time.Now().Format(time.RFC3339), line)
}

type handler struct{}

// Run is the service's main function.
func Run() error { return svc.Run(brand.This.Service, handler{}) }

func (handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	f, err := dataFiles()
	if err != nil {
		return true, 1
	}
	// The installer makes these too; after a rolled back update they may be all that is missing.
	if err := secureData(f); err != nil {
		return true, 1
	}
	if _, err := ownFolder(); err != nil {
		f.log("[error] %v", err)
		return true, 1
	}
	again, err := configureSelf()
	if err != nil {
		f.log("[error] %v", err)
	}
	if again { // the recovery action that was just set starts it again at once
		f.log("[warn] starting once more: Windows had lost this service's own account")
		status <- svc.Status{State: svc.Running} // an installer that waits for it sees that it can start
		time.Sleep(2 * time.Second)
		return true, 3
	}
	updates := winupd.NewManager(winupd.NewWindowsBackend(f.log), f.log)
	m := &machine.Machine{Engine: &Engine{}, Official: Official{}, Store: f, Updates: updates, Now: time.Now, Log: f.log}
	if err := m.Start(); err != nil {
		f.log("the state could not be read: %v", err)
		return true, 2
	}
	up := &updater{files: f, m: m}
	var one sync.Mutex // an app update and Windows updates never run at the same time
	handle := func(r wire.Request) wire.Response {
		var out wire.Response
		if r.Op == wire.OpLog {
			out.Logs = readServiceLog(f, r.LogGen, r.LogOffset)
			return out
		}
		if r.Op == wire.OpInstall || r.Op == wire.OpUpdates {
			one.Lock()
			defer one.Unlock()
		}
		if r.Op == wire.OpUpdates && up.busy() {
			out = m.Handle(wire.Request{Op: wire.OpStatus})
			out.Error = "The app is being updated right now. Try again in a few minutes."
		} else if r.Op == wire.OpInstall {
			err := errors.New("Windows updates are being installed. The app is updated after that.")
			if p := updates.Status(); p == nil || p.Finished != 0 {
				err = up.install(r.Package)
			}
			out = m.Handle(wire.Request{Op: wire.OpStatus})
			if err != nil {
				f.log("[error] %s refused: %v", r.Op, err)
				out.Error = err.Error()
			}
		} else {
			out = m.Handle(r)
		}
		if out.Status != nil {
			out.Status.Version = core.Version
			out.Status.UpdateVersion, out.Status.UpdateError = up.failed()
		}
		return out
	}
	// A fault while answering one request must not end the service: the firewall rules end with
	// its process, so a crash would open the network. The request gets a plain error instead.
	answer := func(r wire.Request) (out wire.Response) {
		err := safe.Call(f.log, "pipe request", func() error { out = handle(r); return nil })
		if err != nil {
			out = wire.Response{Error: "The VPN part of this app ran into a fault. Its protection stays on. Try again."}
		}
		return out
	}
	var mu sync.Mutex
	var pipe io.Closer
	stop, stopped := make(chan struct{}), make(chan struct{})
	go safe.Loop(f.log, "pipe", stop, func() { // the pipe opens once it is known whose it is
		for {
			l, err := listen(f)
			if err == nil {
				mu.Lock()
				select {
				case <-stop:
					mu.Unlock()
					l.Close()
					return
				default:
					pipe = l
				}
				mu.Unlock()
				slots := make(chan struct{}, 8) // more callers wait
				for {
					c, err := l.Accept()
					if err != nil {
						select {
						case <-stop:
							return
						default:
						}
						f.log("[warn] the pipe stopped taking requests, opening it again: %v", err)
						l.Close()
						break
					}
					select {
					case slots <- struct{}{}:
					case <-stop:
						c.Close()
						l.Close()
						return
					}
					go func() {
						defer func() { <-slots }()
						defer safe.Recover(f.log, "pipe request")
						wire.Serve(c, answer)
					}()
				}
			}
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Second):
			}
		}
	})
	go func() {
		defer close(stopped)
		safe.Loop(f.log, "tick", stop, func() {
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
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	f.log("started")
	for r := range requests {
		switch r.Cmd {
		case svc.Interrogate:
			status <- r.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending, WaitHint: 20000}
			close(stop)
			mu.Lock()
			if pipe != nil {
				pipe.Close()
			}
			mu.Unlock()
			<-stopped
			m.Stop()
			f.log("stopped")
			return false, 0
		}
	}
	return false, 0
}

// Ask sends one request to the service. The pipe must belong to Windows, so another program
// cannot pretend to be it.
func Ask(r wire.Request) (wire.Response, error) {
	var out wire.Response
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return out, err
	}
	c, err := (&namedpipe.DialConfig{ExpectedOwner: system}).DialTimeout(pipePath(), 3*time.Second)
	if err != nil {
		return out, errors.New("The VPN part of this app is not running.")
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
		return out, errors.New("The VPN part of this app did not take the request.")
	}
	if err := wire.Write(c, r); err != nil {
		return out, errors.New("The VPN part of this app did not take the request.")
	}
	if err := wire.Read(c, &out); err != nil {
		return out, errors.New("The VPN part of this app did not answer.")
	}
	return out, nil
}

// Installed reports whether the service's file is beside this program.
func Installed() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(filepath.Dir(exe), brand.This.ServiceExe))
	return err == nil
}

// serviceConfig is how the service is registered. The installer registers it; this is set
// again by the service's own program, which the installer's format cannot fully express.
func serviceConfig(c mgr.Config) mgr.Config {
	c.ServiceType, c.StartType, c.DelayedAutoStart = windows.SERVICE_WIN32_OWN_PROCESS, mgr.StartAutomatic, false
	c.ErrorControl, c.Dependencies, c.SidType = mgr.ErrorNormal, []string{"Nsi", "TcpIp"}, windows.SERVICE_SID_TYPE_UNRESTRICTED
	c.ServiceStartName, c.Password = "LocalSystem", ""
	c.DisplayName, c.Description = brand.This.Full, "Keeps this PC's VPN connection. It uses WireGuard."
	return c
}

// configureSelf also makes Windows start the service as early as it can and again at once
// after a crash: without it the rules are gone.
// again means that Windows did not know the service had an account of its own, which the protection
// rules need. That is so after a failed update was taken back. It gets one at its next start.
func configureSelf() (again bool, err error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, errors.New("this needs administrator rights")
	}
	defer m.Disconnect()
	s, err := m.OpenService(brand.This.Service)
	if err != nil {
		return false, fmt.Errorf("the VPN service is not registered: %w", err)
	}
	defer s.Close()
	c, err := s.Config()
	if err == nil {
		again = c.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED
		err = s.UpdateConfig(serviceConfig(c))
	}
	// The last one repeats. After an hour without a crash the count starts again.
	err = errors.Join(err, s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart}, {Type: mgr.ServiceRestart, Delay: time.Second}, {Type: mgr.ServiceRestart, Delay: 5 * time.Second},
	}, 3600), s.SetRecoveryActionsOnNonCrashFailures(true))
	if err != nil {
		return false, fmt.Errorf("the VPN service would not start again by itself: %w", err)
	}
	return again, nil
}
