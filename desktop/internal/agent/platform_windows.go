//go:build windows

package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"wintray/brand"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")

	getSystemDirectory = kernel32.NewProc("GetSystemDirectoryW")
	getDriveType       = kernel32.NewProc("GetDriveTypeW")
	lockWorkStation    = user32.NewProc("LockWorkStation")
	isUserAnAdmin      = shell32.NewProc("IsUserAnAdmin")
	shFileOperation    = shell32.NewProc("SHFileOperationW")
)

const (
	driveRemovable = 2
	driveFixed     = 3
	wow64Key       = 0x0100 // read the 64-bit view of the registry
)

type windowsSystem struct{ sampler sampler }

// NewSystem returns the real Windows.
func NewSystem() System { return &windowsSystem{} }

// systemDir is asked of Windows, not taken from the environment.
func systemDir() string {
	var buf [260]uint16
	n, _, _ := getSystemDirectory.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n >= uintptr(len(buf)) {
		return `C:\Windows\System32`
	}
	return syscall.UTF16ToString(buf[:n])
}

func (*windowsSystem) Local(p string) string { return p }

// IsLink is true for symbolic links and junctions, not for cloud or compressed files.
func (*windowsSystem) IsLink(p string) bool {
	name, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return false
	}
	var d syscall.Win32finddata
	h, err := syscall.FindFirstFile(name, &d)
	if err != nil {
		return false
	}
	syscall.FindClose(h)
	const nameSurrogate = 0x20000000
	return d.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 && d.Reserved0&nameSurrogate != 0
}

func openKey(path string) (syscall.Handle, bool) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, false
	}
	var key syscall.Handle
	err = syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, p, 0, syscall.KEY_QUERY_VALUE|wow64Key, &key)
	return key, err == nil
}

func regText(path, name string) string {
	key, ok := openKey(path)
	if !ok {
		return ""
	}
	defer syscall.RegCloseKey(key)
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	var buf [256]uint16
	var kind uint32
	size := uint32(len(buf) * 2)
	if syscall.RegQueryValueEx(key, n, nil, &kind, (*byte)(unsafe.Pointer(&buf[0])), &size) != nil || kind != syscall.REG_SZ {
		return ""
	}
	return syscall.UTF16ToString(buf[:min(int(size/2), len(buf))])
}

func regExists(path string) bool {
	key, ok := openKey(path)
	if ok {
		syscall.RegCloseKey(key)
	}
	return ok
}

const versionKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

func edition() (name, version string) {
	name = regText(versionKey, "ProductName")
	build := regText(versionKey, "CurrentBuildNumber")
	// Windows 11 still calls itself 10 here.
	if n, _ := strconv.Atoi(build); n >= 22000 {
		name = strings.Replace(name, "Windows 10", "Windows 11", 1)
	}
	version = regText(versionKey, "DisplayVersion")
	if build != "" {
		version = strings.TrimSpace(version + " (build " + build + ")")
	}
	return name, version
}

// Drives lists the fixed and removable drives, never network, CD or virtual drives.
func (*windowsSystem) Drives() []string {
	mask, _, _ := getLogicalDrives.Call()
	out := []string{}
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		drive := string(rune('A'+i)) + ":"
		p, err := syscall.UTF16PtrFromString(drive + `\`)
		if err != nil {
			continue
		}
		kind, _, _ := getDriveType.Call(uintptr(unsafe.Pointer(p)))
		if kind == driveFixed || kind == driveRemovable {
			out = append(out, drive)
		}
	}
	return out
}

// IsElevated reports whether the app was started as administrator.
func IsElevated() bool {
	r, _, _ := isUserAnAdmin.Call()
	return r != 0
}

func (*windowsSystem) Hello() map[string]any {
	computer, _ := os.Hostname()
	name, version := edition()
	return map[string]any{
		"computer": computer,
		"edition":  name,
		"version":  version,
		"user":     os.Getenv("USERNAME"),
		"is_admin": IsElevated(),
		"restart_pending": regExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`) ||
			regExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`),
	}
}

// shutdown runs Windows' own shutdown.exe. Every argument is fixed or a bounded number.
func shutdown(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // it answers at once
	defer cancel()
	cmd := exec.CommandContext(ctx, systemDir()+`\shutdown.exe`, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		return errors.New("Windows did not accept that. There may be no restart waiting, or this account may not do it.")
	}
	return nil
}

func (*windowsSystem) Power(restart bool, delay int) error {
	kind := "/s"
	if restart {
		kind = "/r"
	}
	return shutdown(kind, "/t", strconv.Itoa(delay), "/c", brand.This.Name+" asked this PC to restart or shut down. Save your work.")
}

func (*windowsSystem) CancelPower() error { return shutdown("/a") }

func (*windowsSystem) Lock() error {
	if r, _, _ := lockWorkStation.Call(); r == 0 {
		return errors.New("Windows could not lock this PC.")
	}
	return nil
}

type shFileOp struct { // SHFILEOPSTRUCTW, 64-bit layout
	hwnd     uintptr
	function uint32
	from     *uint16
	to       *uint16
	flags    uint16
	aborted  int32
	mappings uintptr
	title    *uint16
}

func (*windowsSystem) Recycle(p string) error {
	if len(p) < 3 {
		return errPath
	}
	root, err := syscall.UTF16PtrFromString(p[:3])
	if err != nil {
		return errPath
	}
	if kind, _, _ := getDriveType.Call(uintptr(unsafe.Pointer(root))); kind != driveFixed {
		return errors.New("This drive has no Recycle Bin, so nothing was deleted.")
	}
	from, err := syscall.UTF16FromString(p)
	if err != nil {
		return errPath
	}
	from = append(from, 0) // the list ends with two NULs
	const (
		foDelete           = 3
		fofSilent          = 0x0004
		fofNoConfirmation  = 0x0010
		fofAllowUndo       = 0x0040
		fofNoErrorUI       = 0x0400
		fofWantNukeWarning = 0x4000 // ask at the PC rather than destroy for good
	)
	op := shFileOp{function: foDelete, from: &from[0], flags: fofSilent | fofNoConfirmation | fofAllowUndo | fofNoErrorUI | fofWantNukeWarning}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	r, _, _ := shFileOperation.Call(uintptr(unsafe.Pointer(&op)))
	runtime.KeepAlive(from)
	if r != 0 || op.aborted != 0 {
		return errors.New("Windows could not move it to the Recycle Bin. It may be in use.")
	}
	return nil
}
