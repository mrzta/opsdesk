package container

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mrzta/opsdesk/internal/root"
)

// MakeVPN makes the VPN of a new server with a public address, for the installer. The container must start again after it.
func MakeVPN(h *root.Helper, host string) error {
	if exists(filepath.Join(h.State, "admin.json")) || len(h.Settings()) > 0 {
		return errors.New("this server is already set up")
	}
	card, words := "eth0", []string{}
	if out, err := exec.Command("ip", "-4", "route", "show", "default").Output(); err == nil {
		words = strings.Fields(string(out))
	}
	if i := slices.Index(words, "dev"); i >= 0 && i+1 < len(words) {
		card = words[i+1]
	}
	if _, err := h.Do([]string{"server-init", "host=" + host, "lan=" + card}, nil); err != nil {
		return err
	}
	for _, cmd := range []string{"net-apply", "dns-setup"} { // the VPN works without them; the interface says what is missing
		if _, err := h.Do([]string{cmd}, nil); err != nil {
			warn("%s: %v", cmd, err)
		}
	}
	// Made anew at the next start, for the VPN address too.
	return errors.Join(os.Remove(filepath.Join(h.State, "tls", "cert.pem")), os.Remove(filepath.Join(h.State, "tls", "key.pem")))
}
