// Package config loads runtime configuration once from the environment,
// matching opsdesk/config.py and gunicorn.conf.py.
package config

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mrzta/opsdesk/internal/proxy"
)

const (
	DefaultState        = "/var/lib/opsdesk-vpn"
	DefaultActionLog    = "/var/log/opsdesk-vpn/actions.log"
	DefaultSystemLog    = "/var/log/opsdesk-vpn/system.log"
	DefaultHelperSocket = "/run/opsdesk/helper.sock"
	DefaultPort         = 8090
	DefaultOnlineSecs   = 180
)

// Config holds immutable runtime settings parsed from OPSDESK_* env vars.
type Config struct {
	Root               string
	State              string
	ActionLog          string
	HistoryDB          string
	LogsDB             string
	SystemLog          string
	UpdateSettingsFile string
	Auth               string // "password" or "none"
	Backend            string // "system" or "fake"
	Devtools           bool
	ServerName         string
	CanonicalURL       string
	BindAddresses      []string       // space-separated OPSDESK_VPN_BIND; 0.0.0.0 / :: refused
	TrustedProxies     []netip.Prefix // OPSDESK_TRUSTED_PROXY
	AppPort            int
	Version            string
	HelperSocket       string
	OnlineSecs         int
}

// Path returns a path under State.
func (c Config) Path(name string) string {
	return filepath.Join(c.State, name)
}

func (c Config) AdminFile() string           { return c.Path("admin.json") }
func (c Config) SessionsFile() string        { return c.Path("sessions.json") }
func (c Config) SecretFile() string          { return c.Path("secret_key") }
func (c Config) MetaFile() string            { return c.Path("clients.json") }
func (c Config) InvitesFile() string         { return c.Path("invites.json") }
func (c Config) AppTokensFile() string       { return c.Path("app-tokens.json") }
func (c Config) WebInterfaceOffFile() string { return c.Path("web-interface-off") }
func (c Config) TLSCertFile() string         { return filepath.Join(c.State, "tls", "cert.pem") }
func (c Config) TLSKeyFile() string          { return filepath.Join(c.State, "tls", "key.pem") }
func (c Config) TLSZonesDir() string         { return filepath.Join(c.State, "tls", "zones") }

// WebInterfaceOn reports whether the 4.1.0 web interface switch is enabled.
func (c Config) WebInterfaceOn() bool {
	if c.State == "" {
		return true
	}
	_, err := os.Stat(c.WebInterfaceOffFile())
	return os.IsNotExist(err)
}

// ParseBindAddresses parses a space-separated OPSDESK_VPN_BIND value and refuses
// unspecified addresses (0.0.0.0, ::), matching gunicorn.conf.py.
func ParseBindAddresses(raw string) ([]string, error) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		addr, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("invalid OPSDESK_VPN_BIND address %q: %w", f, err)
		}
		if addr.IsUnspecified() {
			return nil, fmt.Errorf("refusing to listen on all interfaces (%s): list LAN/VPN addresses", f)
		}
		out = append(out, addr.String())
	}
	return out, nil
}

// FromEnv builds a Config from the provided lookup function (e.g. os.LookupEnv).
func FromEnv(root string, lookup func(string) (string, bool)) (Config, error) {
	get := func(key, fallback string) string {
		if v, ok := lookup(key); ok && v != "" {
			return v
		}
		return fallback
	}

	auth := strings.ToLower(strings.TrimSpace(get("OPSDESK_VPN_AUTH", "password")))
	if auth != "password" && auth != "none" {
		return Config{}, fmt.Errorf("OPSDESK_VPN_AUTH must be 'password' or 'none'")
	}

	backend := strings.ToLower(strings.TrimSpace(get("OPSDESK_VPN_BACKEND", "system")))
	if backend != "system" && backend != "fake" {
		return Config{}, fmt.Errorf("OPSDESK_VPN_BACKEND must be 'system' or 'fake'")
	}

	state := get("OPSDESK_VPN_STATE", DefaultState)
	port := DefaultPort
	if raw := get("OPSDESK_VPN_PORT", ""); raw != "" {
		if p, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && p >= 1 && p <= 65535 {
			port = p
		}
	}

	bindAddrs, err := ParseBindAddresses(get("OPSDESK_VPN_BIND", ""))
	if err != nil {
		return Config{}, err
	}

	serverName := strings.TrimSpace(get("OPSDESK_VPN_SERVER_NAME", ""))
	if serverName == "" {
		if hn, err := os.Hostname(); err == nil {
			serverName = strings.TrimSpace(hn)
		}
	}
	if len(serverName) > 63 {
		serverName = serverName[:63]
	}

	canonicalURL := strings.TrimRight(strings.TrimSpace(get("OPSDESK_VPN_CANONICAL_URL", "")), "/")

	historyDB := get("OPSDESK_VPN_HISTORY_DB", filepath.Join(state, "history.db"))
	logsDir := filepath.Dir(historyDB)
	if logsDir == "" || logsDir == "." {
		logsDir = state
	}

	devtools := backend == "fake" || get("OPSDESK_VPN_DEVTOOLS", "") == "1"

	return Config{
		Root:               root,
		State:              state,
		ActionLog:          get("OPSDESK_VPN_LOG", DefaultActionLog),
		HistoryDB:          historyDB,
		LogsDB:             get("OPSDESK_VPN_LOGS_DB", filepath.Join(logsDir, "logs.db")),
		SystemLog:          get("OPSDESK_VPN_SYSTEM_LOG", DefaultSystemLog),
		UpdateSettingsFile: get("OPSDESK_VPN_UPDATE_SETTINGS", filepath.Join(state, "updates.json")),
		Auth:               auth,
		Backend:            backend,
		Devtools:           devtools,
		ServerName:         serverName,
		CanonicalURL:       canonicalURL,
		BindAddresses:      bindAddrs,
		TrustedProxies:     proxy.ParseNetworks(get("OPSDESK_TRUSTED_PROXY", "")),
		AppPort:            port,
		Version:            ReadVersion(root),
		HelperSocket:       get("OPSDESK_HELPER_SOCKET", DefaultHelperSocket),
		OnlineSecs:         DefaultOnlineSecs,
	}, nil
}

// ReadVersion parses [project].version from pyproject.toml without external deps.
func ReadVersion(root string) string {
	f, err := os.Open(filepath.Join(root, "pyproject.toml"))
	if err != nil {
		return "unknown"
	}
	defer f.Close()

	inProject := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inProject = line == "[project]"
			continue
		}
		if inProject && strings.HasPrefix(line, "version") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) != 2 || strings.TrimSpace(parts[0]) != "version" {
				continue
			}
			val := strings.TrimSpace(parts[1])
			if idx := strings.IndexByte(val, '#'); idx >= 0 {
				val = strings.TrimSpace(val[:idx])
			}
			val = strings.Trim(val, `"'`)
			if val != "" {
				return val
			}
		}
	}
	return "unknown"
}
