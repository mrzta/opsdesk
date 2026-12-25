package win

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/windows/driver"

	"wintray/internal/vpn/machine"
)

const officialPrefix = "WireGuardTunnel$"

// Official is the tunnels of the WireGuard app, each a Windows service of its own.
type Official struct{}

// OfficialInstalled says whether the WireGuard app is on this PC. Its installer knows only this folder.
func OfficialInstalled() bool {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(dir, "WireGuard", "wireguard.exe"))
	return err == nil
}

// Find returns the running tunnel that talks to the server with this key. Others are only
// looked at, never touched.
func (Official) Find(serverKey string) (*machine.OldTunnel, error) {
	want, err := base64.StdEncoding.DecodeString(serverKey)
	if err != nil || len(want) != 32 {
		return nil, errors.New("the server's key is not valid")
	}
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	names, err := m.ListServices()
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if !strings.HasPrefix(name, officialPrefix) || !talksTo(strings.TrimPrefix(name, officialPrefix), [32]byte(want)) {
			continue
		}
		s, err := m.OpenService(name)
		if err != nil {
			return nil, err
		}
		defer s.Close()
		c, err := s.Config()
		if err != nil {
			return nil, err
		}
		return &machine.OldTunnel{Service: name, Command: c.BinaryPathName}, nil
	}
	return nil, nil
}

func talksTo(adapter string, key [32]byte) bool {
	a, err := driver.OpenAdapter(adapter)
	if err != nil {
		return false
	}
	defer a.Close()
	c, err := a.Configuration()
	if err != nil {
		return false
	}
	for i, p := uint32(0), c.FirstPeer(); i < c.PeerCount; i, p = i+1, p.NextPeer() {
		if p.PublicKey == key {
			return true
		}
	}
	return false
}

func open(t machine.OldTunnel) (*mgr.Mgr, *mgr.Service, error) {
	if !strings.HasPrefix(t.Service, officialPrefix) {
		return nil, nil, errors.New("not a WireGuard tunnel")
	}
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(t.Service)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return m, nil, nil
		}
		m.Disconnect()
		return nil, nil, err
	}
	return m, s, nil
}

func stopService(s *mgr.Service, wait time.Duration) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State != svc.Stopped && st.State != svc.StopPending {
		if _, err = s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if st, err = s.Query(); err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return nil
		}
	}
	return errors.New("it did not stop in time")
}

// Stop stops the tunnel. It stays installed.
func (Official) Stop(t machine.OldTunnel) error {
	m, s, err := open(t)
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s == nil {
		return nil
	}
	defer s.Close()
	return stopService(s, 15*time.Second)
}

// Start starts it again and lets it start with Windows. The WireGuard app may have removed the
// service when it stopped; then it is made again exactly as it was.
func (Official) Start(t machine.OldTunnel) error {
	m, s, err := open(t)
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s == nil {
		words, err := windows.DecomposeCommandLine(t.Command)
		if err != nil || len(words) < 2 {
			return errors.New("the old tunnel's service is gone and cannot be made again")
		}
		s, err = m.CreateService(t.Service, words[0], mgr.Config{
			ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal,
			Dependencies: []string{"Nsi", "TcpIp"}, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
			DisplayName: "WireGuard Tunnel: " + strings.TrimPrefix(t.Service, officialPrefix),
		}, words[1:]...)
		if err != nil {
			return fmt.Errorf("the old tunnel's service could not be made again: %w", err)
		}
	}
	defer s.Close()
	if err := startType(s, mgr.StartAutomatic); err != nil {
		return err
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}

func startType(s *mgr.Service, kind uint32) error {
	return windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, kind, windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil)
}

// Manual keeps the tunnel, but Windows no longer starts it.
func (Official) Manual(t machine.OldTunnel) error {
	m, s, err := open(t)
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s == nil {
		return nil
	}
	defer s.Close()
	return startType(s, mgr.StartManual)
}
