package win

// What the installer asks of the service's program, and the one installer the service runs.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"

	"wintray/brand"
	"wintray/internal/core"
	"wintray/internal/update"
	"wintray/internal/vpn/firewall"
	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

// ApplyArg starts the copy of this program that runs a checked update.
const ApplyArg = "--apply-update"

func secureDir(path, access string) error {
	sd, err := windows.SecurityDescriptorFromString(access)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = 24
	if err := windows.CreateDirectory(name, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	attr, err := windows.GetFileAttributes(name)
	if err != nil {
		return err
	}
	if attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attr&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("the folder is a link")
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil)
}

func secureData(f files) error {
	if err := errors.Join(secureDir(filepath.Dir(f.dir), programAccess), secureDir(f.dir, dataAccess)); err != nil {
		return fmt.Errorf("the data folder could not be made: %w", err)
	}
	return nil
}

// consoleUser is the account of who sits at the PC. Only Windows itself may ask.
func consoleUser() (string, error) {
	var token windows.Token
	if err := windows.WTSQueryUserToken(windows.WTSGetActiveConsoleSessionId(), &token); err != nil {
		return "", err
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// owner is the one user who may use the pipe. sid is who ran the installer; an owner that is
// already there stays, so that an update or repair never hands the VPN to someone else.
func owner(f files, sid string) (string, error) {
	path := filepath.Join(f.dir, "user")
	if have, err := os.ReadFile(path); err == nil {
		if s := strings.TrimSpace(string(have)); validUser(s) {
			return s, nil
		}
	}
	if !validUser(sid) { // a silent install by Windows' own account
		var err error
		if sid, err = consoleUser(); err != nil || !validUser(sid) {
			return "", errors.New("nobody is signed in yet")
		}
	}
	return sid, replace(path, []byte(sid))
}

func validUser(sid string) bool {
	_, err := wire.PipeSecurity(sid)
	return err == nil
}

func listen(f files) (net.Listener, error) {
	sid, err := owner(f, "")
	if err != nil {
		return nil, err
	}
	access, err := wire.PipeSecurity(sid)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(access)
	if err != nil {
		f.log("the pipe's access list is not valid: %v", err)
		return nil, err
	}
	l, err := (&namedpipe.ListenConfig{SecurityDescriptor: sd}).Listen(pipePath())
	if err != nil {
		f.log("the pipe could not be opened: %v", err)
	}
	return l, err
}

// ownFolder is where this program is. The service runs as Windows itself, so that must be a folder
// only administrators fill.
func ownFolder() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(exe)
	if !strings.HasPrefix(strings.ToLower(dir), strings.ToLower(base)+`\`) {
		return "", errors.New("the app can only be installed inside " + base)
	}
	return dir, secureDir(dir, programAccess)
}

// Configure is the installer's step after the files are there and before the service starts.
// sid is the account that runs the installer.
func Configure(sid string) error {
	dir, err := ownFolder()
	if err != nil {
		return err
	}
	f, err := dataFiles()
	if err != nil {
		return err
	}
	if err := secureData(f); err != nil {
		return err
	}
	if _, err := owner(f, sid); err != nil {
		f.log("[warn] no owner yet: %v", err) // the service asks again once somebody is signed in
	}
	// A program that was installed by the app itself, in the data folder's parent.
	if old := filepath.Dir(f.dir); !strings.EqualFold(old, dir) {
		_ = os.Remove(filepath.Join(old, brand.This.ServiceExe))
		_ = os.Remove(filepath.Join(old, "wireguard.dll"))
	}
	// The service sets this again at every start, so it is no reason to take the installation back.
	if _, err := configureSelf(); err != nil {
		f.log("%v", err)
	}
	return nil
}

// Unregister removes a service that no installer made, before the installer registers its own.
func Unregister() error {
	m, err := mgr.Connect()
	if err != nil {
		return errors.New("this needs administrator rights")
	}
	defer m.Disconnect()
	s, err := m.OpenService(brand.This.Service)
	if err != nil {
		return nil // there is none
	}
	defer s.Close()
	return errors.Join(stopService(s, 30*time.Second), s.Delete())
}

// Uninstalled is the last step of removing the program. A saved VPN profile stays; when the
// person chose to remove it, the app already made the service forget it.
func Uninstalled() error {
	lifted := firewall.Lift() // before anything can go wrong: the service left them for a person who wants to be connected
	f, err := dataFiles()
	if err != nil {
		return errors.Join(err, lifted)
	}
	if lifted != nil {
		f.log("[error] the rules that hold without the service could not be taken away: %v. Restart the PC: Windows leaves them out then.", lifted)
	}
	_ = (&Engine{}).Names(nil) // when the service ended without taking them away
	_ = os.RemoveAll(filepath.Join(f.dir, "update"))
	_ = os.Remove(filepath.Join(f.dir, "update.json"))
	_ = os.Remove(filepath.Join(f.dir, "user"))
	if s, err := f.Load(); err == nil && (s.Phase == "" || s.Phase == machine.Idle) && s.Old == nil {
		for _, name := range []string{"state.json", "state.json.new", "user.new", "service.log", "service.log.old"} {
			_ = os.Remove(filepath.Join(f.dir, name))
		}
		_ = os.Remove(f.dir)
		_ = os.Remove(filepath.Dir(f.dir)) // only when empty
	}
	return nil
}

type failure struct {
	Version string `json:"version"`
	Error   string `json:"error"`
}

type updater struct {
	files files
	m     *machine.Machine
	mu    sync.Mutex
	began time.Time
	proc  *os.Process
	done  bool
}

func (u *updater) failed() (version, why string) {
	data, err := os.ReadFile(filepath.Join(u.files.dir, "update.json"))
	var f failure
	if err != nil || json.Unmarshal(data, &f) != nil {
		return "", ""
	}
	return f.Version, f.Error
}

// busy reports whether an update of the app is still running.
func (u *updater) busy() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.busyLocked()
}

// busyLocked reports the same, with u.mu held.
func (u *updater) busyLocked() bool {
	if u.proc == nil || u.done {
		return false
	}
	if u.began.IsZero() || time.Since(u.began) >= 2*installLimit {
		return false
	}
	return true
}

// install takes its own copy of the installer, checks it and hands it to a copy of this
// program that lives outside the service, so that the service can be replaced.
func (u *updater) install(p *wire.Package) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if p == nil {
		return errors.New("There is no update to install.")
	}
	if u.busyLocked() {
		return errors.New("An update is being installed.")
	}
	if s := u.m.Handle(wire.Request{Op: wire.OpStatus}).Status; s == nil || s.Phase != machine.Idle && s.Phase != machine.Active {
		return errors.New("The VPN is being changed right now. Try again in a few minutes.")
	}
	dir := filepath.Join(u.files.dir, "update")
	if err := secureDir(dir, dataAccess); err != nil {
		return errors.New("The update folder could not be made.")
	}
	if _, err := update.New(core.Version).Accept(p.Path, p.Version, p.Signature, dir); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	self, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	runner := filepath.Join(dir, "apply.exe")
	if err := replace(runner, self); err != nil {
		return errors.New("The update could not be started.")
	}
	cmd := exec.Command(runner, ApplyArg, p.Version)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	if err := cmd.Start(); err != nil {
		return errors.New("The update could not be started.")
	}
	_ = os.Remove(filepath.Join(u.files.dir, "update.json"))
	u.began = time.Now()
	u.proc = cmd.Process
	u.done = false
	go func(p *os.Process) {
		_, _ = p.Wait()
		u.mu.Lock()
		if u.proc == p {
			u.done = true
		}
		u.mu.Unlock()
	}(cmd.Process)
	u.files.log("installing version %s; nothing goes past the VPN meanwhile", p.Version)
	return nil
}

// installDir is where the registered service's program is now.
func installDir() (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	s, err := m.OpenService(brand.This.Service)
	if err != nil {
		return "", err
	}
	defer s.Close()
	c, err := s.Config()
	return filepath.Dir(strings.Trim(c.BinaryPathName, `"`)), err
}

// Apply runs the accepted installer. Only the service starts it, from its own folder.
func Apply(version string) error {
	f, err := dataFiles()
	if err != nil {
		return err
	}
	dir := filepath.Join(f.dir, "update")
	self, err := os.Executable()
	if err != nil || !strings.EqualFold(filepath.Dir(self), dir) {
		return errors.New("this is not how an update is started")
	}
	defer os.Remove(filepath.Join(dir, update.Accepted))
	time.Sleep(3 * time.Second) // the app that asked closes meanwhile
	hold := func() (func(), error) {
		state, err := f.Load()
		if err != nil {
			return nil, err
		}
		set, err := firewall.New(machine.Hold(state), 0, 0)
		if set != nil {
			err = nil // or a warning: they are in place
		}
		return set.Close, err
	}
	err = covered(hold, func(over bool) bool {
		r, err := Ask(wire.Request{Op: wire.OpStatus})
		if err != nil && over {
			startService(f)
		}
		return guarded(r.Status, version, over)
	}, func() {
		runInstaller(f, dir, version)
		if err := reopen(f); err != nil {
			f.log("[error] the app could not be opened again: %v", err)
		}
	})
	if err != nil {
		updateFailed(f, version, "Windows did not take the rules that keep everything closed meanwhile, so the old version stays: "+err.Error())
		return reopen(f)
	}
	return nil
}

// covered runs work, which replaces the service, while the rules of this program hold in the place of its own. They end
// as soon as the service's are there, because the new tunnel is blocked by them too, and a minute after the work
// in any case, or with this process: nobody stays offline for good. Without them nothing is replaced.
func covered(hold func() (lift func(), err error), guarded func(over bool) bool, work func()) error {
	lift, err := hold()
	if err != nil {
		return err
	}
	done, end := make(chan struct{}), (<-chan time.Time)(nil)
	go func() {
		defer close(done)
		work()
	}()
	for ended := false; !ended; {
		select {
		case <-done:
			done, end = nil, time.After(time.Minute)
		case <-end:
			ended = true
		case <-time.After(time.Second):
			ended = guarded(end != nil)
		}
	}
	lift()
	if done != nil {
		<-done
	}
	return nil
}

// guarded is whether the service that answers keeps everything closed by itself: the new one, or once the installer is
// over the one that is there. A person who does not want to be connected needs nothing closed.
func guarded(s *wire.Status, version string, over bool) bool {
	return s != nil && (!s.Want || (over || s.Version == version) && s.Protection != nil && s.Protection.Problem == "")
}

// updateFailed notes the reason for the app, which does not try that version again by itself.
func updateFailed(f files, version, why string) {
	f.log("update to %s failed: %s", version, why)
	data, _ := json.Marshal(failure{version, why}) // two strings: it cannot fail
	if err := replace(filepath.Join(f.dir, "update.json"), data); err != nil {
		f.log("the reason the update failed could not be kept for the app: %v", err)
	}
}

func runInstaller(f files, dir, version string) {
	system, err := windows.GetSystemDirectory()
	// A Windows Installer that hangs must not keep the VPN away for ever.
	ctx, cancel := context.WithTimeout(context.Background(), installLimit)
	defer cancel()
	var code int
	for try := range 2 { // what stopped it may be over a little later
		if try > 0 {
			f.log("the update to %s failed (code %d); trying once more", version, code)
			startService(f)
			time.Sleep(20 * time.Second)
		}
		code = 0
		if err == nil {
			err = exec.CommandContext(ctx, filepath.Join(system, "msiexec.exe"), "/i", filepath.Join(dir, update.Accepted), "/qn", "/norestart",
				"/l*", filepath.Join(dir, "install.log")).Run()
		}
		if ctx.Err() != nil {
			err = errHung
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code, err = exit.ExitCode(), nil
		}
		if err != nil || code != 1603 && code != 1618 { // failed on the way, or another installer is busy
			break
		}
	}
	if err != nil || code != 0 && code != 3010 && code != 1641 {
		why := fmt.Sprintf("Windows Installer did not finish (code %d), so the old version stays.", code)
		if errors.Is(err, errHung) {
			why = "Windows Installer did not finish in time, so the update was stopped."
		} else if err != nil {
			why = fmt.Sprintf("Windows Installer did not start, so the old version stays: %v", err)
		}
		if data, err := os.ReadFile(filepath.Join(dir, "install.log")); err == nil {
			for _, line := range update.Reasons(data) {
				f.log("installer: %s", line)
				if strings.Contains(line, "Error ") && !strings.Contains(why, " It said: ") {
					why += " It said: " + line
				}
			}
		}
		updateFailed(f, version, why)
		startService(f)
	}
}

// installLimit is how long Windows Installer may take for the app's own update. Nothing goes out meanwhile.
const installLimit = 5 * time.Minute

var errHung = errors.New("Windows Installer did not finish in time")

func startService(f files) {
	m, err := mgr.Connect()
	if err != nil {
		f.log("the VPN service could not be started again: %v", err)
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(brand.This.Service)
	if err != nil {
		f.log("the VPN service could not be started again: %v", err)
		return
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State == svc.Stopped {
		if err := s.Start(); err != nil {
			f.log("the VPN service could not be started again: %v", err)
		}
	}
}

// reopen starts the installed app again, quietly, as its owner in the sessions they are signed in to.
func reopen(f files) error {
	where, err := installDir()
	if err != nil {
		return err
	}
	app := filepath.Join(where, brand.This.Exe)
	want, err := os.ReadFile(filepath.Join(f.dir, "user"))
	if err != nil {
		return err
	}
	var list *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &list, &count); err != nil {
		return err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(list)))
	for _, session := range unsafe.Slice(list, count) {
		var token windows.Token
		if session.State != windows.WTSActive || windows.WTSQueryUserToken(session.SessionID, &token) != nil {
			continue
		}
		u, err := token.GetTokenUser()
		if err == nil && u.User.Sid.String() == strings.TrimSpace(string(want)) {
			cmd := exec.Command(app, "--updated")
			cmd.Dir = filepath.Dir(app)
			cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(token)}
			if cmd.Env, err = token.Environ(false); err == nil && cmd.Start() == nil {
				_ = cmd.Process.Release()
			}
		}
		token.Close()
	}
	return nil
}
