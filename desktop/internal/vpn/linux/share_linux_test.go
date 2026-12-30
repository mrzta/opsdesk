package linux

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"wintray/internal/vpn/machine"
	"wintray/internal/vpn/wire"
)

// This test program is also the process of the shared network.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == ShareArg {
		if Share() != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--humble" { // which file it can still read
		if err := humble(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		_, readErr := os.ReadFile(os.Args[2])
		rootErr := syscall.Setresuid(0, 0, 0)
		status, _ := os.ReadFile("/proc/thread-self/status")
		fmt.Printf("%v %v %v\n%s", os.Getuid(), errors.Is(readErr, fs.ErrPermission), rootErr != nil, status)
		return
	}
	os.Exit(m.Run())
}

// It is not root any more, reads nothing of root's, and can not go back.
func TestTheSharedNetworkIsNobody(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root has rights to give away")
	}
	t.Setenv("SNAP", "")
	secret := filepath.Join("/tmp", filepath.Base(t.TempDir())+".secret")
	if err := os.WriteFile(secret, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(secret)
	out, err := exec.Command("/proc/self/exe", "--humble", secret).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, want := range []string{"65534 true true\n", "\nUid:\t65534\t65534\t65534\t65534\n", "\nCapPrm:\t0000000000002000\n", "\nCapEff:\t0000000000002000\n", "\nNoNewPrivs:\t1\n"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("%q is missing in %s", want, out)
		}
	}
}

func TestTheSharedNetworkHasItsOwnProcess(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root has rights to give away")
	}
	key := base64.StdEncoding.EncodeToString(append(make([]byte, 31), 7))
	e := &Engine{Log: t.Logf}
	p := machine.ShareProfile{Private: key, Public: key, Net: "192.0.2.0/24", Link: &wire.ShareLink{PublicKey: key, Endpoint: "127.0.0.1:51999", Address: "198.18.240.6"}}
	for range 2 { // the second needs the port of the first
		if err := e.ShareUp(p, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1500 * time.Millisecond)
		if at, on := e.ShareStats(); !on || !at.IsZero() {
			t.Fatalf("at work: %v, heard %v", on, at)
		}
		e.ShareDown()
		if _, on := e.ShareStats(); on {
			t.Fatal("still at work")
		}
	}
	if err := e.ShareUp(p, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	_ = e.share.cmd.Process.Kill() // it dies, and the service hears of it
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		if _, on := e.ShareStats(); !on {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("it is gone, and counts as at work")
		}
	}
	e.ShareDown()
	p.Link = nil
	if e.ShareUp(p, "127.0.0.1") == nil {
		t.Error("shares what nobody allowed")
	}
}
