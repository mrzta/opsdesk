package root

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// As process 1 the helper becomes the parent of what goes to the background: no dead dnsmasq may stay in the list of
// processes, which has room for 512.
func TestNoDeadDNSMasqStays(t *testing.T) {
	path, err := exec.LookPath("dnsmasq")
	if err != nil || os.Geteuid() != 0 {
		t.Fatal("needs root and dnsmasq")
	}
	runtime.LockOSThread() // a network of its own; the thread ends with the test
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	const subreaper = 36 // PR_SET_CHILD_SUBREAPER: like process 1
	if _, _, e := syscall.Syscall(syscall.SYS_PRCTL, subreaper, 1, 0); e != 0 {
		t.Fatal(e)
	}
	defer syscall.Syscall(syscall.SYS_PRCTL, subreaper, 0, 0) //nolint:errcheck // it worked before
	c := dnsCall(t)
	c.Proc, c.Tools = "/proc", []string{filepath.Dir(path)}
	put(t, c.zoneConf(), "")
	put(t, c.blocklistConf(), "")
	for _, slot := range []int{0, 1} {
		conf, _ := c.dnsFiles(slot)
		put(t, conf, c.renderDNS(c.dnsSettings(), slot))
		for range 3 {
			if err := c.startDNS(slot); err != nil || c.dnsPID(slot) == 0 {
				t.Fatal(slot, err)
			}
		}
		_ = syscall.Kill(c.dnsPID(slot), syscall.SIGKILL) // it dies by itself
		if err := c.startDNS(slot); err != nil {
			t.Fatal(slot, err)
		}
		put(t, conf, "no such setting\n")
		for range 3 {
			if err := c.startDNS(slot); err == nil || c.dnsPID(slot) != 0 {
				t.Error("started with a bad setting")
			}
		}
	}
	c.stopDNS(0)
	if pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil); err != syscall.ECHILD {
		t.Errorf("a process is left: %d %v", pid, err)
	}
}
