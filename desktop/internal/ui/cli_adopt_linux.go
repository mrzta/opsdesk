//go:build linux

package ui

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"syscall"

	"wintray/brand"
	"wintray/internal/core"
)

// A PC that had the app with a window is connected already: its service kept the tunnel, and only the address of the server's page is
// with the person who used the window, not with root. The first command with sudo takes it over from there, so that nobody needs a
// new invitation after changing packages. It is an address and the mark of a certificate, nothing secret: the server knows this PC by
// its address in the VPN.

// windowSettings is the file of the person who ran sudo, or "".
func windowSettings() string {
	u, err := user.LookupId(os.Getenv("SUDO_UID"))
	if err != nil || u.HomeDir == "" || u.Uid == "0" {
		return ""
	}
	return filepath.Join(u.HomeDir, ".config", brand.This.Folder, "tray.json")
}

// adopt takes the server over from that file when this program knows none yet, and says whether it did.
func adopt(path string) bool {
	if now, err := core.LoadSettings(); path == "" || err != nil || now.Address != "" {
		return false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return false
	}
	var was core.Settings
	if json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&was) != nil {
		return false
	}
	at, err := url.Parse(was.Address)
	pin, err2 := hex.DecodeString(was.PinSHA256)
	if err != nil || at.Scheme != "https" || at.Host == "" || at.Path != "" || at.User != nil || err2 != nil || len(pin) != 0 && len(pin) != 32 {
		return false
	}
	return core.SaveSettings(core.Settings{Address: was.Address, PinSHA256: was.PinSHA256}) == nil
}
