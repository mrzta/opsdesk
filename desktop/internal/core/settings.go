package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"wintray/brand"
	"wintray/internal/update"
)

// Settings are saved in %APPDATA%\<folder>\tray.json. The token is never kept here.
type Settings struct {
	Address   string `json:"address"`
	PinSHA256 string `json:"pin_sha256"`
	// NoAutoUpdate is the unticked "Install updates by itself"; updating is on by default.
	NoAutoUpdate bool `json:"no_auto_update,omitempty"`
	// FailedUpdate is a version that was rolled back; it is not installed by itself again.
	FailedUpdate string `json:"failed_update,omitempty"`
	// UpdateSeen is since when this PC knows of the newest version: it waits a day before it installs by itself.
	UpdateSeen update.Seen `json:"update_seen,omitzero"`
	// NoStartup is Start with Windows switched off for the installer's entry, which the person
	// cannot change without administrator rights.
	NoStartup bool `json:"no_startup,omitempty"`
	// NoVPNSetup is "Not now" in the setup window: it does not open by itself again.
	NoVPNSetup bool `json:"no_vpn_setup,omitempty"`
	// OpenAfterUpdate is set while an update installs with the window open: the new version opens it again.
	OpenAfterUpdate bool `json:"open_after_update,omitempty"`
}

// Home is the folder of the settings when a program keeps them for the whole PC and not for one person: the command line on Linux, which root
// runs. "": the person's own folder.
var Home string

func configFile() (string, error) {
	if Home != "" {
		return filepath.Join(Home, "tray.json"), nil
	}
	if base := os.Getenv("APPDATA"); base != "" {
		return filepath.Join(base, brand.This.Folder, "tray.json"), nil
	}
	if runtime.GOOS == "windows" {
		return "", errors.New("APPDATA is not set, so the settings file cannot be found.")
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", errors.New("Could not find a place to keep the settings.")
	}
	return filepath.Join(base, brand.This.Folder, "tray.json"), nil
}

// LoadSettings reads the saved settings. A missing file means first run: zero settings, no error.
func LoadSettings() (Settings, error) {
	path, err := configFile()
	if err != nil {
		return Settings{}, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Settings{}, nil
	}
	if err != nil {
		return Settings{}, &safeError{"Could not read the saved settings.", err}
	}
	var s Settings
	if err := json.Unmarshal(data, &s); err != nil {
		// The damaged file is kept beside, for a look later, and the next save starts afresh.
		if rerr := os.Rename(path, path+damaged); rerr != nil {
			return Settings{}, &safeError{"The saved settings file is damaged. Delete it and set up the server again.",
				fmt.Errorf("%w; setting it aside: %w", err, rerr)}
		}
		return Settings{}, &safeError{"The saved settings file was damaged and has been set aside. Set up the server again.", err}
	}
	return s, nil
}

// damaged is added to the name of a settings file that could not be read.
const damaged = ".damaged"

// RemoveSettings deletes the saved settings file. A missing file is not an error.
func RemoveSettings() error {
	path, err := configFile()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &safeError{"Could not remove the saved settings.", err}
	}
	if err := os.Remove(path + damaged); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &safeError{"Could not remove the saved settings.", err}
	}
	return nil
}

// SaveSettings writes the settings atomically with owner-only permissions.
func SaveSettings(s Settings) error {
	path, err := configFile()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("Could not create the settings folder.")
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return errors.New("Could not save the settings.")
	}
	tmp, err := os.CreateTemp(dir, ".tray-*.tmp")
	if err != nil {
		return errors.New("Could not save the settings.")
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return errors.New("Could not save the settings.")
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		cleanup()
		return errors.New("Could not save the settings.")
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return errors.New("Could not save the settings.")
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return errors.New("Could not save the settings.")
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return errors.New("Could not save the settings.")
	}
	return nil
}

// normalizeAddress returns the canonical https origin (no trailing slash), hostname and port.
// Only HTTPS is allowed; http:// is refused with a plain message.
func normalizeAddress(raw string) (base, host, port string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", errors.New("Enter the server's address, like https://your-server.example.")
	}
	if strings.ContainsAny(s, "\r\n\t\x00") {
		return "", "", "", errors.New("The server address has an invalid character.")
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "http:") {
		if !plainHTTPAllowed(s) {
			return "", "", "", errors.New("http:// is not allowed. Use https:// with the server's address.")
		}
	}
	if strings.HasPrefix(s, "//") {
		return "", "", "", errors.New("Enter the server's address, like https://your-server.example.")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", "", errors.New("That server address is not valid. Enter it like https://your-server.example.")
	}
	scheme := "https"
	if strings.EqualFold(u.Scheme, "https") {
		// normal
	} else if strings.EqualFold(u.Scheme, "http") && plainHTTPAllowed(s) {
		scheme = "http"
	} else if strings.EqualFold(u.Scheme, "http") {
		return "", "", "", errors.New("http:// is not allowed. Use https:// with the server's address.")
	} else {
		return "", "", "", errors.New("Only https:// addresses are allowed.")
	}
	if u.Opaque != "" {
		return "", "", "", errors.New("That server address is not valid. Enter it like https://your-server.example.")
	}
	if u.User != nil {
		return "", "", "", errors.New("Do not include a user name or password in the server address.")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", "", "", errors.New("Enter the server's address, like https://your-server.example.")
	}
	if u.Path != "" && u.Path != "/" {
		return "", "", "", errors.New("Enter only the server's address, without a page path.")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", "", "", errors.New("Enter only the server's address, without a query or #.")
	}
	host = strings.ToLower(u.Hostname())
	if strings.ContainsAny(host, " %/\\?#@") {
		return "", "", "", errors.New("That server address is not valid.")
	}
	port = u.Port()
	if port != "" {
		n, convErr := strconv.Atoi(port)
		if convErr != nil || n < 1 || n > 65535 {
			return "", "", "", errors.New("The server address has an invalid port.")
		}
	}
	hostPart := host
	if strings.Contains(host, ":") {
		hostPart = "[" + host + "]"
	}
	defaultPort := (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
	if port != "" && !defaultPort {
		base = scheme + "://" + hostPart + ":" + port
	} else {
		base = scheme + "://" + hostPart
	}
	return base, host, port, nil
}

// normalizePin accepts the fingerprint shown by CertError ("AA:BB:.." or lowercase) and
// returns the canonical uppercase colon form.
func normalizePin(pin string) (string, error) {
	s := strings.ToUpper(strings.TrimSpace(pin))
	if s == "" {
		return "", nil
	}
	hex := strings.ReplaceAll(s, ":", "")
	if len(hex) != 64 {
		return "", errors.New("The saved certificate fingerprint is not valid. It must be 32 pairs of hex digits, like AA:BB:CC:....")
	}
	for _, c := range hex {
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return "", errors.New("The saved certificate fingerprint is not valid. It must be 32 pairs of hex digits, like AA:BB:CC:....")
		}
	}
	parts := make([]string, 32)
	for i := 0; i < 32; i++ {
		parts[i] = hex[i*2 : i*2+2]
	}
	return strings.Join(parts, ":"), nil
}

func sameHostPort(a, b *url.URL) bool {
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return ""
}

// PageURL turns a page's path into a URL on the same server. Anything that
// could point at another host or another scheme is refused.
func PageURL(address, path string) (string, error) {
	base, _, _, err := normalizeAddress(address)
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", errors.New("There is no page to open.")
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return "", errors.New("Open only a page on the " + brand.This.Name + " server.")
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return "", errors.New("Open only a page on the " + brand.This.Name + " server.")
		}
	}
	u, err := url.Parse(path)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "", errors.New("Open only a page on the " + brand.This.Name + " server.")
	}
	if !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "", errors.New("Open only a page on the " + brand.This.Name + " server.")
	}
	return base + path, nil
}

func fmtHTTPStatus(code int) string {
	return fmt.Sprintf("the server answered with HTTP %d", code)
}
