package win

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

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
	if len(os.Args) == 2 && os.Args[1] == "--humble" {
		if err := humble(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		token := windows.GetCurrentProcessToken()
		buf, n := make([]byte, 4096), uint32(0)
		err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buf[0], uint32(len(buf)), &n)
		left := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0])).PrivilegeCount
		err2 := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, &buf[0], uint32(len(buf)), &n)
		fmt.Printf("%d %s %v %v", left, (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0])).Label.Sid, err, err2)
		return
	}
	os.Exit(m.Run())
}

// It has no privilege left, and the level of a normal program.
func TestTheSharedNetworkIsHumble(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(self, "--humble").CombinedOutput(); err != nil || string(out) != "0 S-1-16-8192 <nil> <nil>" {
		t.Errorf("%v: %s", err, out)
	}
}

func TestTheSharedNetworkHasItsOwnProcess(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(append(make([]byte, 31), 7))
	e := &Engine{Log: t.Logf}
	p := machine.ShareProfile{Private: key, Public: key, Net: "192.0.2.0/24", Link: &wire.ShareLink{PublicKey: key, Endpoint: "127.0.0.1:51999", Address: "198.18.240.6"}}
	if _, on := e.ShareStats(); on {
		t.Fatal("at work before it was asked")
	}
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
