//go:build windows

package ui

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"wintray/brand"
	"wintray/internal/setup"
)

var connectTitle = "Connect to " + brand.This.Name

type windowsProcesses struct {
	mu      sync.Mutex
	targets map[uint32]uintptr // process handle by process id
}

func newWindowsProcesses() setup.Processes { return &windowsProcesses{} }

func (p *windowsProcesses) closeTargets() {
	for _, h := range p.targets {
		closeHandle.Call(h)
	}
	p.targets = map[uint32]uintptr{}
}

// RequestQuit asks every other running copy (including v1.0.0) to close: its tray window, or its
// Connect window when that is still open. WM_CLOSE is a clean quit for both. Never a kill.
func (p *windowsProcesses) RequestQuit() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeTargets()
	p.askToClose()
	return nil
}

func (p *windowsProcesses) askToClose() {
	for _, w := range [][2]string{{brand.This.Tray + "Window", ""}, {"#32770", connectTitle}, {"#32770", "Connect to " + brand.This.Tray}} {
		class := ptr(w[0])
		var title *uint16
		if w[1] != "" {
			title = ptr(w[1])
		}
		var after uintptr
		for {
			hwnd, _, _ := findWindowEx.Call(0, after, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)))
			if hwnd == 0 {
				break
			}
			after = hwnd
			var pid uint32
			windowProcessID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
			if int(pid) == os.Getpid() {
				continue
			}
			if _, seen := p.targets[pid]; !seen {
				if h, _, _ := openProcess.Call(SYNCHRONIZE, 0, uintptr(pid)); h != 0 {
					p.targets[pid] = h
				}
			}
			postMessage.Call(hwnd, WM_CLOSE, 0, 0)
		}
		runtime.KeepAlive(class)
		runtime.KeepAlive(title)
	}
}

// WaitStopped waits for them to end. It asks again every second: closing the Connect window of a
// copy can leave its tray window open.
func (p *windowsProcesses) WaitStopped(timeout time.Duration) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.closeTargets()
	deadline := time.Now().Add(timeout)
	for i := 1; ; i++ {
		all := true
		for _, h := range p.targets {
			if r, _, _ := waitForObject.Call(h, 0); r != WAIT_OBJECT_0 {
				all = false
			}
		}
		if all {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		if i%20 == 0 {
			p.askToClose()
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The arguments are always fixed words of this program.
func startDetached(exe, workDir string, args []string) error {
	cmd := exec.Command(exe, args...)
	cmd.Dir = workDir
	if err := cmd.Start(); err != nil {
		return errors.New("the program could not be started")
	}
	_ = cmd.Process.Release()
	return nil
}
