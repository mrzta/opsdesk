//go:build windows

package ui

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"

	"wintray/brand"
	"wintray/internal/desk/store"
)

// The old full app was called OpsDesk Preview. These names are its fixed identity, kept here
// only for the one-time takeover.
const (
	previewName    = "OpsDesk Preview"
	previewExeName = "OpsDeskPreview.exe"
)

var uninstallGUID = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// previewPlan is the fast part of the takeover, worked out before the window exists. The slow
// uninstall and the removal of the old folder run afterwards in the background.
type previewPlan struct {
	oldAddress    string
	oldDir        string
	oldDirExists  bool
	oldInstallDir string
	oldInstalled  bool
	canClean      bool // the settings were saved in this or an earlier start
}

// takeoverPreview reads and saves the old full app's settings before the window exists and,
// when it can, moves its browser folder into place before the first WebView2 starts. A failure
// is logged; the old app and folder stay for the background step or the next start.
func takeoverPreview(logf func(string, ...any)) *previewPlan {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return nil
	}
	oldDir := filepath.Join(local, previewName)
	newDir := filepath.Join(local, brand.This.Folder)
	oldSettingsPath := filepath.Join(oldDir, "settings.json")
	newSettingsPath := filepath.Join(newDir, "settings.json")
	oldInstallDir := filepath.Join(local, "Programs", previewName)

	oldDirExists := pathExists(oldDir)
	oldInstalled := pathExists(filepath.Join(oldInstallDir, previewExeName)) || previewUninstallGUID() != ""
	if !oldDirExists && !oldInstalled {
		return nil
	}
	plan := &previewPlan{
		oldDir: oldDir, oldDirExists: oldDirExists,
		oldInstallDir: oldInstallDir, oldInstalled: oldInstalled,
	}
	if !closePreviewExe(oldInstallDir, 2*time.Second) {
		logf("preview takeover: the old app is still running; it will be closed in the background")
	}
	marker := filepath.Join(newDir, "preview-settings-saved")
	savedBefore := pathExists(marker)

	if oldDirExists {
		oldSettings, err := store.Load(oldSettingsPath)
		if err != nil {
			if savedBefore {
				logf("preview takeover: the old settings could not be read again; the earlier copy is used: %v", err)
				plan.canClean = true
			} else {
				logf("preview takeover: the old settings could not be read and will be tried again next start: %v", err)
				return plan
			}
		} else {
			plan.oldAddress = oldSettings.Address
			existing, err := store.Load(newSettingsPath)
			if err != nil {
				logf("preview takeover: the new settings could not be read and will be tried again next start: %v", err)
				return plan
			}
			merged := existing
			if merged.Address == "" && oldSettings.Address != "" {
				merged.Address = oldSettings.Address
			}
			if merged.Window.W == 0 && merged.Window.H == 0 && oldSettings.Window.W > 0 && oldSettings.Window.H > 0 {
				merged.Window = oldSettings.Window
			}
			if oldSettings.BackgroundHint {
				merged.BackgroundHint = true
			}
			if err := store.Save(newSettingsPath, merged); err != nil {
				logf("preview takeover: the settings could not be moved and will be tried again next start: %v", err)
				return plan
			}
			plan.canClean = true
			if !savedBefore {
				if err := os.WriteFile(marker, []byte("saved\n"), 0o600); err != nil {
					logf("preview takeover: the note that the settings were saved could not be written: %v", err)
				}
			}
			if oldSettings.Window.W > 0 && oldSettings.Window.H > 0 {
				if wp := placementPath(); wp != "" {
					if _, err := os.Stat(wp); errors.Is(err, os.ErrNotExist) {
						w := placementFile{X: oldSettings.Window.X, Y: oldSettings.Window.Y,
							W: oldSettings.Window.W, H: oldSettings.Window.H, Maximized: oldSettings.Window.Maximized}
						if data, err := json.Marshal(w); err == nil {
							if err := writeFile(wp, data); err != nil {
								logf("preview takeover: the window place was not moved: %v", err)
							}
						}
					}
				}
			}
		}
	} else {
		// No old settings folder: only the old program needs to go.
		plan.canClean = true
	}

	if plan.canClean && oldDirExists {
		oldBrowser := filepath.Join(oldDir, "browser")
		newBrowser := filepath.Join(newDir, "browser")
		if pathExists(oldBrowser) && !pathExists(newBrowser) {
			// The old app can hold its browser folder open. If it could not be closed above,
			// the new app starts with a fresh folder and the old one stays for the background.
			if err := os.MkdirAll(newDir, 0o700); err != nil {
				logf("preview takeover: the new data folder could not be made: %v", err)
			} else if err := os.Rename(oldBrowser, newBrowser); err != nil {
				logf("preview takeover: the old browser data could not be moved now; starting fresh and leaving it for later: %v", err)
			}
		}
	}
	return plan
}

// finish does the slow part of the takeover off the UI thread: close a still running old app,
// remove the old per-user installation quietly, then remove its old data folder once the
// settings were saved.
func (p *previewPlan) finish(logf func(string, ...any)) {
	if p == nil || !p.canClean {
		return
	}
	if p.oldInstalled {
		closePreviewExe(p.oldInstallDir, 10*time.Second)
		if err := uninstallPreview(); err != nil {
			logf("preview takeover: the old app could not be removed quietly and will be tried again next start: %v", err)
			return
		}
	}
	if p.oldDirExists {
		if err := os.RemoveAll(p.oldDir); err != nil {
			logf("preview takeover: the old data folder could not be removed and will be tried again next start: %v", err)
			return
		}
	}
	if p.oldInstalled && pathExists(p.oldInstallDir) {
		if err := os.RemoveAll(p.oldInstallDir); err != nil {
			logf("preview takeover: the old program folder could not be removed: %v", err)
		}
	}
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

type processEntry32 struct {
	Size            uint32
	Usage           uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	Threads         uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [260]uint16
}

func processImagePath(pid uint32) string {
	h, _, _ := openProcess.Call(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer closeHandle.Call(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := queryImageName.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 || size == 0 || int(size) > len(buf) {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

func previewPIDs(exe string) []uint32 {
	snap, _, _ := toolhelpSnapshot.Call(TH32CS_SNAPPROCESS, 0)
	if snap == 0 || snap == ^uintptr(0) {
		return nil
	}
	defer closeHandle.Call(snap)
	var entry processEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	var pids []uint32
	r, _, _ := process32First.Call(snap, uintptr(unsafe.Pointer(&entry)))
	for r != 0 {
		if pid := entry.ProcessID; pid != 0 && pid != uint32(os.Getpid()) {
			if path := processImagePath(pid); path != "" && strings.EqualFold(filepath.Clean(path), filepath.Clean(exe)) {
				pids = append(pids, pid)
			}
		}
		r, _, _ = process32Next.Call(snap, uintptr(unsafe.Pointer(&entry)))
	}
	return pids
}

type closePreviewCtx struct{ pids map[uint32]bool }

func closePreviewWindow(hwnd, lparam uintptr) uintptr {
	if ctx := (*closePreviewCtx)(windowsPointer(lparam)); ctx != nil {
		var pid uint32
		windowProcessID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if ctx.pids[pid] {
			// The old full app hides on WM_CLOSE; WM_ENDSESSION with wParam 1 ends it cleanly.
			postMessage.Call(hwnd, WM_ENDSESSION, 1, 0)
			postMessage.Call(hwnd, WM_CLOSE, 0, 0)
		}
	}
	return 1
}

var enumClosePreview = syscall.NewCallback(closePreviewWindow)

func processRunning(pid uint32) bool {
	h, _, _ := openProcess.Call(SYNCHRONIZE, 0, uintptr(pid))
	if h == 0 {
		return false
	}
	defer closeHandle.Call(h)
	r, _, _ := waitForObject.Call(h, 0)
	return r != WAIT_OBJECT_0
}

// closePreviewExe asks the OpsDeskPreview.exe inside its own install folder of this user to
// end cleanly and waits for it. Never a kill.
func closePreviewExe(installDir string, timeout time.Duration) bool {
	exe := filepath.Join(installDir, previewExeName)
	if !pathExists(exe) {
		return true
	}
	pids := previewPIDs(exe)
	if len(pids) == 0 {
		return true
	}
	ctx := closePreviewCtx{pids: map[uint32]bool{}}
	for _, pid := range pids {
		ctx.pids[pid] = true
	}
	enumWindows.Call(enumClosePreview, uintptr(unsafe.Pointer(&ctx)))
	runtime.KeepAlive(&ctx)
	deadline := time.Now().Add(timeout)
	for {
		alive := false
		for _, pid := range pids {
			if processRunning(pid) {
				alive = true
				break
			}
		}
		if !alive {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func previewUninstallGUID() string {
	keys := []string{
		`Software\Microsoft\Windows\CurrentVersion\Uninstall`,
	}
	for _, base := range keys {
		for _, flags := range []uint32{
			registry.READ | registry.ENUMERATE_SUB_KEYS | registry.QUERY_VALUE | registry.WOW64_64KEY,
			registry.READ | registry.ENUMERATE_SUB_KEYS | registry.QUERY_VALUE | registry.WOW64_32KEY,
			registry.READ | registry.ENUMERATE_SUB_KEYS | registry.QUERY_VALUE,
		} {
			k, err := registry.OpenKey(registry.CURRENT_USER, base, flags)
			if err != nil {
				continue
			}
			names, err := k.ReadSubKeyNames(-1)
			k.Close()
			if err != nil {
				continue
			}
			for _, name := range names {
				sk, err := registry.OpenKey(registry.CURRENT_USER, base+`\`+name, registry.QUERY_VALUE)
				if err != nil {
					continue
				}
				display, _, _ := sk.GetStringValue("DisplayName")
				uninstall, _, _ := sk.GetStringValue("UninstallString")
				quiet, _, _ := sk.GetStringValue("QuietUninstallString")
				sk.Close()
				if !strings.EqualFold(strings.TrimSpace(display), previewName) {
					continue
				}
				for _, text := range []string{quiet, uninstall} {
					if g := uninstallGUID.FindString(text); g != "" {
						return "{" + g + "}"
					}
				}
			}
		}
	}
	return ""
}

func uninstallPreview() error {
	guid := previewUninstallGUID()
	if guid == "" {
		// The registry entry may already be gone while a leftover folder is not.
		return nil
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		return errors.New("the Windows folder is unknown")
	}
	msiexec := filepath.Join(root, "System32", "msiexec.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, msiexec, "/x", guid, "/qn", "/norestart")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	err := cmd.Run()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return errors.New("the old app's uninstall took too long")
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code := exit.ExitCode()
		// Already removed (1605) or a restart is pending (3010/1641).
		if code == 1605 || code == 3010 || code == 1641 {
			return nil
		}
		return errors.New("the old app's uninstall ended with code " + strconv.Itoa(code))
	}
	return err
}
