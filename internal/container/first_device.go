package container

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/mrzta/opsdesk/internal/root"
)

// The first device of a new server with a public address, for the installer. Until there is an admin account, that
// device, known by its VPN address, may make it without the setup link.
const firstDevice = "first-device" // also the file with its address

// MakeFirstDevice makes the VPN and that device. The container must start again after it.
func MakeFirstDevice(h *root.Helper, host string) error {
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
	if _, err := h.Do([]string{"add", firstDevice, "split"}, nil); err != nil {
		return err
	}
	conf, err := profile(h)
	if err != nil {
		return err
	}
	address, _, _ := strings.Cut(conf["Address"], "/")
	return errors.Join(
		os.WriteFile(filepath.Join(h.State, firstDevice), []byte(address+"\n"), 0o644), //nolint:gosec // no secret
		// Made anew at the next start, for the VPN address too.
		os.Remove(filepath.Join(h.State, "tls", "cert.pem")), os.Remove(filepath.Join(h.State, "tls", "key.pem")),
	)
}

// FirstDeviceCode is that device's settings as one code to paste into the OpsDesk app, which holds its private key and
// the fingerprint of this server's certificate. desktop/internal/vpn/wire/code.go reads it.
func FirstDeviceCode(h *root.Helper, port int) (string, error) {
	cert, err := certificate(h)
	if err != nil {
		return "", err
	}
	conf, err := profile(h)
	if err != nil {
		return "", err
	}
	bind, err := bound(h)
	if err != nil {
		return "", err
	}
	return pack(conf, cert.Raw, "https://"+net.JoinHostPort(bind[len(bind)-1], strconv.Itoa(port)))
}

// profile is the device's WireGuard file. No two sections have the same key.
func profile(h *root.Helper) (map[string]string, error) {
	text, err := h.Do([]string{"conf", firstDevice}, nil)
	return parseProfile(string(text)), err
}

func parseProfile(text string) map[string]string {
	conf := map[string]string{}
	for line := range strings.Lines(text) {
		if key, value, ok := strings.Cut(line, "="); ok {
			conf[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return conf
}

// pack puts the keys and the fingerprint as they are, the rest as lines, and four bytes to notice a cut-off copy.
func pack(conf map[string]string, cert []byte, web string) (string, error) {
	var raw []byte
	for _, name := range []string{"PrivateKey", "PresharedKey", "PublicKey"} {
		key, err := base64.StdEncoding.DecodeString(conf[name])
		if err != nil || len(key) != 32 {
			return "", fmt.Errorf("the profile of %s has no %s", firstDevice, name)
		}
		raw = append(raw, key...)
	}
	fingerprint := sha256.Sum256(cert)
	lines := strings.Join([]string{conf["Endpoint"], conf["Address"], conf["AllowedIPs"], conf["DNS"], web}, "\n")
	raw = append(append(raw, fingerprint[:]...), strings.ReplaceAll(lines, " ", "")...)
	sum := sha256.Sum256(raw)
	return "OPSDESK1" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(append(raw, sum[:4]...)), nil
}
